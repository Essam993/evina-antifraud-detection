(async function () {
    const debugEl = document.getElementById('debug');
    const statusEl = document.getElementById('status');
    const warningEl = document.getElementById('warning');

    function log(...parts) {
        const t = new Date().toISOString().replace('T', ' ').split('.')[0];
        debugEl.textContent += `[${t}] ` + parts.map(p => (typeof p === 'object' ? JSON.stringify(p) : String(p))).join(' ') + '\n';
        debugEl.scrollTop = debugEl.scrollHeight;
        console.log(...parts);
    }

    function setStatus(s) { statusEl.textContent = 'Status: ' + s; log('STATUS ->', s); }
    function showWarning(msg) { warningEl.style.display = 'block'; warningEl.textContent = msg; log('WARNING ->', msg); }
    function hideWarning() { warningEl.style.display = 'none'; warningEl.textContent = ''; }

    // correlatorId: unique per process (changes on page refresh)
    const correlatorId = Date.now();
    log('Generated new correlatorId for this session:', correlatorId);


    // WebSocket monitor
    (function monitorWebSocket() {
        const OriginalWebSocket = window.WebSocket;
        function WrappedWebSocket(url, protocols) {
            log('WebSocket attempted:', url);
            const ws = protocols ? new OriginalWebSocket(url, protocols) : new OriginalWebSocket(url);
            ws.addEventListener('open', () => log('WebSocket OPEN:', url));
            ws.addEventListener('close', ev => log('WebSocket CLOSE:', url, 'code=' + ev.code));
            ws.addEventListener('error', ev => log('WebSocket ERROR:', url, ev?.message || ev));
            return ws;
        }
        WrappedWebSocket.prototype = OriginalWebSocket.prototype;
        Object.assign(WrappedWebSocket, OriginalWebSocket);
        window.WebSocket = WrappedWebSocket;
        log('WebSocket monitor installed.');
    })();

    async function getUserIP() {
        try {
            const res = await fetch('https://corsproxy.io/?url=' + encodeURIComponent('https://api.ipify.org?format=json'));
            const json = await res.json();
            return json.ip;
        } catch (err) {
            log('Failed to fetch IP via ipify; using fallback.', err?.message || err);
            return '0.0.0.0';
        }
    }

    function scanForAntifraudData() {
        const keys = ['DCBProtect', 'antifraud', 'fraudToken', 'protectionToken', 'deviceFingerprint', 'DCBProtectInit', 'dcbprotect'];
        const res = {};
        keys.forEach(k => { if (window[k]) res[k] = window[k]; });
        // try helper getters if present
        try {
            if (window.DCBProtect && typeof window.DCBProtect.get === 'function') {
                const tok = window.DCBProtect.get('protectionToken') || window.DCBProtect.get('fraudToken');
                if (tok) res.protectionToken = res.protectionToken || tok;
            }
        } catch (e) { /* ignore */ }
        return res;
    }

    let antifraudData = {};
    let lastAccessToken = null;
    let lastResourceKey = null;
    let lastOperatorKey = null;
    let lastUserId = null;
    let packName = null;
    let planName = null;

    async function fetchAndInjectAntifraud({ token, resourceKey, operatorKey, userId, packName: pName, planName: plName }) {
        setStatus('fetching antifraud script');
        hideWarning();

        const antifraudEndpoint = 'https://api.tangerine-digital.com/api/merchant/v1/antifraud/fetch';
        const proxiedEndpoint = 'https://corsproxy.io/?url=' + encodeURIComponent(antifraudEndpoint);

        lastAccessToken = token;
        lastResourceKey = resourceKey;
        lastOperatorKey = operatorKey;
        lastUserId = userId;
        packName = pName;
        planName = plName;

        const payload = {
            packName: packName,
            planName: planName,
            providerType: "TELECO",
            providerName: lastOperatorKey,
            ip: await getUserIP(),
            userAgent: navigator.userAgent,
            source: "WEB"
        };

        try {
            const res = await fetch(proxiedEndpoint, {
                method: 'POST',
                headers: {
                    'Authorization': 'Bearer ' + token,
                    'Content-Type': 'application/json',
                    'CorrelatorId': correlatorId,
                    'ResourceKey': resourceKey
                },
                body: JSON.stringify(payload)
            });

            // read content-type and text; support JSON wrapper or raw JS string
            const contentType = (res.headers.get('content-type') || '').toLowerCase();
            let jsText = '';
            if (contentType.includes('application/json')) {
                const json = await res.json();
                jsText = json.jsString || json.js || (json.data && json.data.js) || '';
                log('Antifraud endpoint returned JSON; extracted js length:', jsText.length);
            } else {
                jsText = await res.text();
                log('Antifraud endpoint returned raw text length:', jsText.length);
            }

            if (!jsText || !jsText.trim()) throw new Error('Empty JS from antifraud endpoint — check token/resourceKey or server response');
            log('Antifraud script length:', jsText.length);

            // Heuristic: if returned content is a quoted string literal, wrap it into an inner script
            const trimmed = jsText.trim();
            let wrapperUsed = false;

            if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
                // it's probably a JS string literal: assign to window.__dcbprotect_string, then create inner script
                const assignScript = 'window.__dcbprotect_string = ' + trimmed + ';\n' +
                    '(function(){ try{ var inner = document.createElement("script"); inner.type="text/javascript"; inner.text = window.__dcbprotect_string; (document.head || document.getElementsByTagName("head")[0]).appendChild(inner);} catch(e){ console && console.error(e); }})();\n';
                const s = document.createElement('script');
                s.type = 'text/javascript';
                s.text = assignScript;
                document.body.appendChild(s);
                wrapperUsed = true;
                log('Injected wrapper for quoted-script payload (wrapperUsed=true).');
            } else {
                // inject raw JS
                const s = document.createElement('script');
                s.type = 'text/javascript';
                s.defer = false; // ensure immediate execution
                s.text = jsText;

                const head = document.head || document.getElementsByTagName('head')[0];
                head.appendChild(s);

                log('✅ Antifraud script injected into <head> and executed.');

            }

            // After injection, dispatch both event names to ensure provider boots
            try {
                document.dispatchEvent(new Event('DCBProtectRun'));
                document.dispatchEvent(new Event('DCBProtect:run'));
                log('Dispatched DCBProtectRun and DCBProtect:run events.');
            } catch (err) {
                log('Error dispatching run events:', err);
            }

            // Try to call helper methods if present (some providers expose async token getters)
            try {
                if (window.DCBProtect && typeof window.DCBProtect.getProtectionToken === 'function') {
                    const tok = await window.DCBProtect.getProtectionToken();
                    if (tok) {
                        antifraudData.protectionToken = tok;
                        log('Retrieved protectionToken via DCBProtect.getProtectionToken().');
                    }
                } else if (window.DCBProtect && typeof window.DCBProtect.get === 'function') {
                    const tok = window.DCBProtect.get('protectionToken') || window.DCBProtect.get('fraudToken');
                    if (tok) {
                        antifraudData.protectionToken = antifraudData.protectionToken || tok;
                        log('Retrieved token via DCBProtect.get().');
                    }
                }
            } catch (e) {
                log('Error calling DCBProtect helper:', e);
            }

            // Wait up to 8s for globals to appear
            const waitStart = Date.now();
            while (Date.now() - waitStart < 8000) {
                antifraudData = Object.assign(antifraudData, scanForAntifraudData());
                if (Object.keys(antifraudData).length > 0) break;
                await new Promise(r => setTimeout(r, 300));
            }

            if (Object.keys(antifraudData).length === 0) {
                // Provide richer diagnostics for backend team
                showWarning('Antifraud script injected but no DCBProtect globals found. Check: (1) script content returned, (2) CSP, (3) provider may refuse to run on localhost or file://, (4) proxy may have stripped content.');
                log('Antifraud globals not found. Last scanned antifraudData:', antifraudData);
                // For debugging: show the first 500 characters of fetched script (redact sensitive tokens)
                const preview = jsText.slice(0, 500).replace(/(token|key|secret|resource|authorization)[^,\n]*/ig, '[REDACTED]');
                log('Fetched script preview (first 500 chars):', preview);
                setStatus('antifraud injected (no globals)');
                return { ok: true, injected: true, globalsFound: false };
            } else {
                hideWarning();
                setStatus('antifraud injected (globals found)');
                log('Antifraud data detected:', antifraudData);
                return { ok: true, injected: true, globalsFound: true, antifraudData };
            }
        } catch (e) {
            showWarning('Antifraud error: ' + e.message);
            setStatus('antifraud failed');
            log('fetchAndInject error:', e);
            return { ok: false, error: e.message };
        }

        document.dispatchEvent(new Event('DCBProtectRun'));
        document.dispatchEvent(new Event('DCBProtect:run'));

    }

    async function doSubscribe({ operator, userId, packName, planName, token, resource }) {

        lastAccessToken = token;
        lastResourceKey = resource;
        lastOperatorKey = operator;
        lastUserId = userId;
        packName = packName;
        planName = planName;

        if (!lastAccessToken || !lastResourceKey) {
            showWarning('Missing token or resource key.');
            return;
        }
        setStatus('calling subscription API');

        const endpoint = 'https://corsproxy.io/?url=' + encodeURIComponent('https://api.tangerine-digital.com/api/sp/v1/subscription/suboptin/');
        const body = {
            packName: packName,
            planName: planName,
            userId: lastUserId,
            userIdType: "MSISDN",
            providerType: "TELECO",
            providerName: lastOperatorKey,
            source: "WEB",
            transactionId: correlatorId,
            ip: await getUserIP(),
            userAgent: navigator.userAgent
        };

        const headers = {
            'Authorization': 'Bearer ' + lastAccessToken,
            'Content-Type': 'application/json',
            'CorrelatorId': correlatorId,
            'ResourceKey': lastResourceKey
        };

        if (lastOperatorKey !== 'STC_BHR') {
            antifraudData = scanForAntifraudData();
            if (antifraudData.protectionToken) headers['X-DCBProtect-ProtectionToken'] = String(antifraudData.protectionToken);
            if (antifraudData.fraudToken) headers['X-DCBProtect-FraudToken'] = String(antifraudData.fraudToken);
            if (antifraudData.deviceFingerprint) headers['X-DCBProtect-DeviceFingerprint'] = String(antifraudData.deviceFingerprint);
        }

        const redactedHeaders = Object.assign({}, headers);
        if (redactedHeaders['Authorization']) redactedHeaders['Authorization'] = '[REDACTED]';
        if (redactedHeaders['X-DCBProtect-ProtectionToken']) redactedHeaders['X-DCBProtect-ProtectionToken'] = '[REDACTED]';
        if (redactedHeaders['X-DCBProtect-FraudToken']) redactedHeaders['X-DCBProtect-FraudToken'] = '[REDACTED]';

        log('Subscription request headers (redacted):', redactedHeaders);
        log('Subscription request body:', body);

        try {
            const resp = await fetch(endpoint, { method: 'POST', headers, body: JSON.stringify(body) });
            const text = await resp.text();
            log('Subscription status:', resp.status);
            log('Response:', text);

            if (resp.ok) {
                setStatus('subscribe success');
                log('✅ Subscription success — redirecting to checkout...');

                // ✅ Redirect to your checkout URL
                if (lastOperatorKey === 'DU') {
                    const redirectURL = `https://checkout.dcbprotect.com/?m=tangerine_digital_du_uae&ti=PROVIDER_DU_ANTI-FRAUD_SESSION_DAILYCAL-WEEKLY-${correlatorId}&locale=en`;
                    window.location.href = redirectURL;
                } else {
                    // ✅ For non-DU operators — show OTP UI
                    setStatus('subscription ok - waiting for OTP');
                    log('Operator is not DU — showing OTP input');
                    document.getElementById('otp-section').style.display = 'block';
                }


            } else {
                setStatus('subscribe failed');
                showWarning('Subscription failed. See logs for details.');
            }

        } catch (e) {
            showWarning('Subscription error: ' + e.message);
            setStatus('subscribe error');
        }
    }

    // UI wiring
    const loadBtn = document.getElementById('loadBtn');
    const subscribeDailycal = document.getElementById('subscribe-dailycal');

    loadBtn.addEventListener('click', async () => {
        debugEl.textContent = '';
        const operator = document.getElementById('operatorSelect').value;
        const userId = document.getElementById('userId').value;
        const packName = document.getElementById('packName').value;
        const planName = document.getElementById('planName').value;
        const token = document.getElementById('tokenInput').value.trim();
        const resource = document.getElementById('resourceInput').value.trim();
        if (!token) return showWarning('Please set access token.');
        if (!resource) return showWarning('Please set resource key.');
        loadBtn.disabled = true;
        const result = await fetchAndInjectAntifraud({ token, resourceKey: resource, operatorKey: operator, userId, packName, planName });
        // enable subscribe even if globals not found so you can test server behavior,
        // but keep disabled if fetch failed entirely
        lastAccessToken = token;
        lastResourceKey = resource;
        lastOperatorKey = operator;
        loadBtn.disabled = false;
    });


    const pinsubmit = document.getElementById('pinsubmit');
    pinsubmit.addEventListener('click', async () => {
        const otpValue = document.getElementById('otpInput').value.trim();
        if (!otpValue) {
            showWarning('Please enter the OTP.');
            return;
        }

        hideWarning();
        setStatus('verifying OTP...');
        log('Sending OTP verification for non-DU operator:', otpValue);

        // Example verification API endpoint — replace with real one if available
        const verifyEndpoint = 'https://corsproxy.io/?url=' + encodeURIComponent('https://api.tangerine-digital.com/api/sp/v1/subscription/suboptinConfirm/');

        try {
            const res = await fetch(verifyEndpoint, {
                method: 'POST',
                headers: {
                    'Authorization': 'Bearer ' + lastAccessToken,
                    'Content-Type': 'application/json',
                    'CorrelatorId': correlatorId,
                    'ResourceKey': lastResourceKey
                },
                body: JSON.stringify({
                    packName: packName,
                    planName: planName,
                    userId: lastUserId,
                    userType: "MSISDN",
                    providerType: "TELECO",
                    providerName: lastOperatorKey,
                    source: "WEB",
                    otp: otpValue,
                    ip: await getUserIP(),
                    userAgent: navigator.userAgent,
                })
            });

            const text = await res.text();
            log('OTP verification response:', text);

            if (res.ok) {
                setStatus('OTP verified successfully');
                log('✅ OTP verified');
            } else {
                showWarning('Invalid OTP. Please try again.');
                setStatus('otp failed');
            }
        } catch (e) {
            showWarning('OTP verification failed: ' + e.message);
            setStatus('otp error');
        }
    });


    subscribeDailycal.addEventListener('click', async () => {
        subscribeDailycal.disabled = true;
        debugEl.textContent = '';
        const operator = document.getElementById('operatorSelect').value;
        const userId = document.getElementById('userId').value;
        const packName = document.getElementById('packName').value;
        const planName = document.getElementById('planName').value;
        const token = document.getElementById('tokenInput').value.trim();
        const resource = document.getElementById('resourceInput').value.trim();
        if (!token) return showWarning('Please set access token.');
        if (!resource) return showWarning('Please set resource key.');
        await doSubscribe({ operator, userId, packName, planName, token, resource });
        subscribeDailycal.disabled = false;
    });

    // Friendly startup log
    log('Page initialised. Click "Load + Execute Antifraud" to start. Run on http(s) (localhost) not file://');
    log('Persistent correlatorId:', correlatorId);
})();