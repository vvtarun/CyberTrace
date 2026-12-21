# CyberTrace project flow

## Application flow

Start → load saved pool, devices, requests, and graph → choose Admin or Normal User.

Admin configures the IP range, reviews allocated devices and requests, approves static IP requests, manages database whitelist permission, edits the graph, and opens its graphical display. Normal users register a device, receive a random available dynamic IP or request a chosen static IP, request database permission, and view their request history.

## IP allocation

- Admin enters the first and last IPv4 address. The inclusive range can contain at most 256 addresses.
- Dynamic allocation selects one available address at random and assigns it immediately.
- A static request is accepted only if the requested address belongs to the pool and is free. It is reserved while pending so another request cannot claim it.
- Admin approval assigns that address; denial frees the pending reservation.
- There are no lease timers, renewals, or expiry queue.

## Database permission and graph

Registration, IP assignment, graph reachability, and whitelist permission are separate. A user sends a database-access request; the admin may approve or deny it. Approval grants authorization by device ID. It does not create a graph path. The configured graph contains only explicitly entered nodes and connections.

The graph is undirected and weighted with positive simulated costs. Option 7 prints DFS/Dijkstra and chokepoint analysis, writes `data/graph_view.html`, and asks the operating system to open that file in the default browser. This is the only graphical display; all project menus and actions remain in the terminal. The viewer is generated with C++ and uses no Python or GUI framework.

## Persistence

At startup, CyberTrace reads `data/ip_pool.txt`, `data/devices.txt`, `data/requests.txt`, and `data/network.txt`. It rebuilds the AVL registry, IP availability, pending request list, and graph. Changes are saved to these files; simulated events are appended to `data/security_logs.txt`.

## Where the DAA structures and algorithms are used

| Structure or algorithm | Use in CyberTrace |
|---|---|
| AVL tree | Stores devices by stable device name/ID; balanced search and insertion are O(log n) worst case. |
| Fixed-array IP pool | Tracks address availability and allocation separately from device lookup. |
| DFS | Finds graph reachability, connected components, and simple paths. Reachability is O(V+E); simple path enumeration can be exponential, so displayed paths are capped. |
| Dijkstra | Finds a lowest-cost route through positive-cost edges in O((V+E) log V) with a custom binary heap. |
| Articulation-point and bridge DFS | Finds nodes or connections whose removal separates graph sections in O(V+E). |

These graph results describe only the configured simulation; they do not identify real network weaknesses. BFS is not implemented.

## Classroom demonstration

1. Configure the IP pool as Admin.
2. Register a device as a Normal User.
3. Allocate a dynamic IP, then register another device and request a static IP.
4. Approve the static request as Admin.
5. Request database access as a user and review the request as Admin.
6. Add a node or connection in the topology menu and display the graph.
7. Return to the user menu and show the saved request history.
