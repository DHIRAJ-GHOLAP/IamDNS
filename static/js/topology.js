/**
 * IamDNS Dashboard — topology.js
 * Visualizes network structure using Vis.js
 */

'use strict';

(function() {
    let network = null;
    let nodes = new vis.DataSet([]);
    let edges = new vis.DataSet([]);
    let physicsEnabled = true;

    function initTopology() {
        const container = document.getElementById('topology-canvas');
        if (!container) return;

        const data = { nodes, edges };
        const options = {
            nodes: {
                shape: 'dot',
                size: 20,
                font: { size: 12, color: '#7a9abf', face: 'JetBrains Mono' },
                borderWidth: 2,
                shadow: true
            },
            edges: {
                width: 2,
                color: { color: '#1e3050', highlight: '#00d4ff' },
                arrows: { to: { enabled: true, scaleFactor: 0.5 } },
                smooth: { type: 'curvedCW', roundness: 0.2 }
            },
            groups: {
                gateway: {
                    color: { background: '#ff3b5c', border: '#ff3b5c' },
                    size: 30,
                    icon: { face: 'FontAwesome', code: '\uf0e8', size: 50, color: '#ff3b5c' }
                },
                host: {
                    color: { background: '#00d4ff', border: '#00d4ff' }
                }
            },
            physics: {
                enabled: true,
                barnesHut: { gravitationalConstant: -2000, centralGravity: 0.3, springLength: 95 },
                stabilization: { iterations: 100 }
            },
            interaction: {
                hover: true,
                dragNodes: true,
                zoomView: true
            }
        };

        network = new vis.Network(container, data, options);

        network.on('click', function(params) {
            if (params.nodes.length > 0) {
                const nodeId = params.nodes[0];
                const nodeData = nodes.get(nodeId);
                console.log('Node clicked:', nodeData);
                // Potential for detail modal here
            }
        });
    }

    async function refreshTopology() {
        try {
            const res = await fetch('/api/recon/topology');
            const data = await res.json();
            
            // Sync nodes
            const existingNodeIds = nodes.getIds();
            const newNodeIds = data.nodes.map(n => n.id);
            
            // Elements to remove
            existingNodeIds.forEach(id => {
                if (!newNodeIds.includes(id)) nodes.remove(id);
            });
            
            // Elements to add/update
            data.nodes.forEach(n => {
                if (!nodes.get(n.id)) {
                    nodes.add(n);
                } else {
                    nodes.update(n);
                }
            });

            // Sync edges
            edges.clear();
            edges.add(data.edges);

            if (network) network.stabilize();
        } catch (e) {
            console.error('Topology refresh failed:', e);
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        initTopology();
        refreshTopology();

        const btnRefresh = document.getElementById('btn-refresh-topology');
        if (btnRefresh) btnRefresh.addEventListener('click', refreshTopology);

        const btnTogglePhysics = document.getElementById('btn-toggle-physics');
        if (btnTogglePhysics) {
            btnTogglePhysics.addEventListener('click', () => {
                physicsEnabled = !physicsEnabled;
                network.setOptions({ physics: { enabled: physicsEnabled } });
                btnTogglePhysics.classList.toggle('active', !physicsEnabled);
            });
        }
    });

    // Handle SocketIO discovery events
    if (window.socket) {
        window.socket.on('scan_results', () => {
            refreshTopology();
        });
    }

    // Export refresh for global use
    window.refreshTopology = refreshTopology;

})();
