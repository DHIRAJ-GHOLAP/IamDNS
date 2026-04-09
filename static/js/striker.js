/**
 * IamDNS Dashboard — striker.js
 * Controls the Rogue Access Point (Striker AP) operations
 */

'use strict';

(function() {
    let statusInterval = null;
    let lootInterval = null;

    function initStriker() {
        const btnStart = document.getElementById('btn-striker-start');
        const btnStop = document.getElementById('btn-striker-stop');

        if (btnStart) {
            btnStart.addEventListener('click', async () => {
                const ssid = document.getElementById('striker-ssid').value;
                const channel = document.getElementById('striker-channel').value;
                const scenario = document.getElementById('striker-scenario').value;
                const rateLimit = parseInt(document.getElementById('striker-rate-limit').value) || 0;
                const isolate = document.getElementById('striker-isolate').checked;

                try {
                    const res = await fetch('/api/striker/start', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ 
                            ssid, 
                            channel, 
                            scenario,
                            rate_limit: rateLimit > 0 ? rateLimit : null,
                            isolate
                        })
                    });
                    const data = await res.json();
                    if (data.ok) {
                        toast(`Striker AP Launched: ${ssid}`, 'success');
                        updateUI(true);
                        startPolling();
                    } else {
                        toast(`Launch Failed: ${data.error}`, 'error');
                    }
                } catch (e) {
                    toast(`Connection Error: ${e}`, 'error');
                }
            });
        }
        
        initSSIDScanner();
    }

    function initSSIDScanner() {
        const ssidInput = document.getElementById('striker-ssid');
        if (!ssidInput) return;

        const scanBtn = document.createElement('button');
        scanBtn.className = 'btn-ghost btn-sm';
        scanBtn.innerHTML = 'Scan';
        scanBtn.style.marginLeft = '10px';
        ssidInput.parentNode.appendChild(scanBtn);

        scanBtn.addEventListener('click', async () => {
            scanBtn.textContent = 'Scanning...';
            scanBtn.disabled = true;
            try {
                const res = await fetch('/api/striker/scan');
                const data = await res.json();
                if (data.ssids && data.ssids.length > 0) {
                    const selected = prompt("Select SSID to clone:\n\n" + data.ssids.join('\n'));
                    if (selected) ssidInput.value = selected;
                } else {
                    toast('No SSIDs found', 'info');
                }
            } catch (e) {
                toast('Scan failed', 'error');
            } finally {
                scanBtn.textContent = 'Scan';
                scanBtn.disabled = false;
            }
        });
    }

    function updateUI(running) {
        const btnStart = document.getElementById('btn-striker-start');
        const btnStop = document.getElementById('btn-striker-stop');
        const ssidInput = document.getElementById('striker-ssid');
        const channelInput = document.getElementById('striker-channel');
        const scenarioInput = document.getElementById('striker-scenario');
        const rateLimitInput = document.getElementById('striker-rate-limit');
        const isolateInput = document.getElementById('striker-isolate');

        const inputs = [ssidInput, channelInput, scenarioInput, rateLimitInput, isolateInput];

        if (running) {
            btnStart.style.display = 'none';
            btnStop.style.display = 'block';
            inputs.forEach(i => { if (i) i.disabled = true; });
        } else {
            btnStart.style.display = 'block';
            btnStop.style.display = 'none';
            inputs.forEach(i => { if (i) i.disabled = false; });
        }
    }

    async function pollStatus() {
        try {
            const res = await fetch('/api/striker/status');
            const data = await res.json();
            
            updateUI(data.running);
            
            const tbody = document.getElementById('striker-victim-tbody');
            const countBadge = document.getElementById('striker-client-count');
            
            if (data.clients && data.clients.length > 0) {
                countBadge.textContent = `${data.clients.length} Clients`;
                tbody.innerHTML = data.clients.map(c => `
                    <tr>
                        <td>${c.hostname || 'Unknown'}</td>
                        <td>${c.ip}</td>
                        <td><code>${c.mac}</code></td>
                    </tr>
                `).join('');
            } else {
                countBadge.textContent = '0 Clients';
                tbody.innerHTML = '<tr><td colspan="3" class="empty-state">No clients connected</td></tr>';
            }
        } catch (e) {
            console.error('Striker status poll failed:', e);
        }
    }

    async function pollLoot() {
        try {
            const res = await fetch('/api/striker/loot');
            const data = await res.json();
            const lootCont = document.getElementById('striker-loot');
            
            if (data.loot && data.loot.length > 0) {
                lootCont.innerHTML = data.loot.map(line => `
                    <div class="loot-entry">
                        <span class="loot-ts">[CAPTURE]</span> ${line}
                    </div>
                `).join('');
                lootCont.scrollTop = lootCont.scrollHeight;
            } else {
                lootCont.innerHTML = '<div class="empty-state">Waiting for credentials...</div>';
            }
        } catch (e) {
            console.error('Striker loot poll failed:', e);
        }
    }

    function startPolling() {
        if (!statusInterval) statusInterval = setInterval(pollStatus, 3000);
        if (!lootInterval) lootInterval = setInterval(pollLoot, 2000);
    }

    function stopPolling() {
        clearInterval(statusInterval);
        clearInterval(lootInterval);
        statusInterval = null;
        lootInterval = null;
    }

    document.addEventListener('DOMContentLoaded', () => {
        initStriker();
        pollStatus(); // Initial check
    });

})();
