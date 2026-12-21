#include <chrono>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

#include "include/DeviceRegistry.hpp"
#include "include/IPPool.hpp"
#include "include/NetworkGraph.hpp"

using namespace cybertrace;

const int MAX_REQUESTS = 2000;

struct Request {
    std::string deviceId;
    std::string type;       // STATIC_IP or DATABASE
    std::string ipAddress;
    std::string status;     // PENDING, APPROVED, or DENIED
    long long createdAt;
};

class CyberTraceApp {
private:
    DeviceAVL devices;
    IPPool ipPool;
    NetworkGraph network;
    Request requests[MAX_REQUESTS];
    int requestCount = 0;
    std::mt19937 randomEngine{std::random_device{}()};

    std::string dataFile(const std::string& fileName) const {
        return "data/" + fileName;
    }

    static void ensureDataFolder() {
#ifdef _WIN32
        _mkdir("data");
#else
        mkdir("data", 0755);
#endif
    }

    std::string ask(const std::string& prompt) {
        std::cout << prompt;
        std::string answer;
        std::getline(std::cin, answer);
        return answer;
    }

    int askNumber(const std::string& prompt, int minimum, int maximum) {
        while (true) {
            std::string answer = ask(prompt);
            std::stringstream input(answer);
            int number;
            char extra;
            if ((input >> number) && !(input >> extra) &&
                number >= minimum && number <= maximum) return number;
            std::cout << "Enter a number from " << minimum << " to " << maximum << ".\n";
        }
    }

    static long long nowSeconds() {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }

    static std::string cleanField(std::string text) {
        for (char& character : text)
            if (character == '|') character = '/';
        return text;
    }

    static int split(const std::string& line, char delimiter,
                     std::string fields[], int limit) {
        int count = 0;
        std::string part;
        for (char character : line) {
            if (character == delimiter) {
                if (count < limit) fields[count++] = part;
                part.clear();
            } else {
                part += character;
            }
        }
        if (count < limit) fields[count++] = part;
        return count;
    }

    static bool parseIPv4(const std::string& address, unsigned long long& value) {
        std::stringstream input(address);
        std::string part;
        value = 0;
        int octetCount = 0;
        while (std::getline(input, part, '.')) {
            if (part.empty() || octetCount >= 4) return false;
            std::stringstream octetInput(part);
            int octet;
            char extra;
            if (!(octetInput >> octet) || (octetInput >> extra) ||
                octet < 0 || octet > 255) return false;
            value = (value << 8) | static_cast<unsigned long long>(octet);
            ++octetCount;
        }
        return octetCount == 4;
    }

    static std::string timeText(long long seconds) {
        std::time_t stamp = static_cast<std::time_t>(seconds);
        std::tm* local = std::localtime(&stamp);
        if (local == nullptr) return "Unknown time";
        char buffer[32];
        std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", local);
        return buffer;
    }

    bool hasPendingStaticIP(const std::string& ip) const {
        for (int i = 0; i < requestCount; ++i)
            if (requests[i].type == "STATIC_IP" && requests[i].ipAddress == ip &&
                requests[i].status == "PENDING") return true;
        return false;
    }

    bool hasPendingRequest(const std::string& id, const std::string& type) const {
        for (int i = 0; i < requestCount; ++i)
            if (requests[i].deviceId == id && requests[i].type == type &&
                requests[i].status == "PENDING") return true;
        return false;
    }

    bool addRequest(const std::string& id, const std::string& type,
                    const std::string& ip, const std::string& status) {
        if (requestCount >= MAX_REQUESTS) return false;
        requests[requestCount++] = {id, type, ip, status, nowSeconds()};
        saveRequests();
        return true;
    }

    void saveDevices() const {
        std::ofstream file(dataFile("devices.txt"));
        Device saved[MAX_DEVICES];
        int count = devices.copyToArray(saved, MAX_DEVICES);
        for (int i = 0; i < count; ++i) {
            const Device& device = saved[i];
            file << cleanField(device.id) << '|' << cleanField(device.name) << '|'
                 << cleanField(device.kind) << '|' << device.ip << '|'
                 << device.allocation << '|' << (device.whitelisted ? 1 : 0) << '\n';
        }
    }

    void savePool() const {
        std::ofstream file(dataFile("ip_pool.txt"));
        if (ipPool.ready()) file << ipPool.getFirstAddress() << '|' << ipPool.size() << '\n';
    }

    void saveNetwork() const {
        std::ofstream file(dataFile("network.txt"));
        for (int i = 0; i < MAX_GRAPH_NODES; ++i) {
            std::string id = network.idAtIndex(i);
            if (!id.empty()) file << "N|" << id << '|' << network.typeAtIndex(i) << '\n';
        }
        Connection edge;
        for (int i = 0; network.connectionAt(i, edge); ++i)
            file << "E|" << network.idAtIndex(edge.first) << '|'
                 << network.idAtIndex(edge.second) << '|' << edge.cost << '\n';
    }

    void saveRequests() const {
        std::ofstream file(dataFile("requests.txt"));
        for (int i = 0; i < requestCount; ++i) {
            const Request& request = requests[i];
            file << request.deviceId << '|' << request.type << '|'
                 << request.ipAddress << '|' << request.status << '|'
                 << request.createdAt << '\n';
        }
    }

    void logEvent(const std::string& event) const {
        std::ofstream file(dataFile("security_logs.txt"), std::ios::app);
        file << nowSeconds() << '|' << cleanField(event) << '\n';
    }

    void saveAll() const {
        saveDevices();
        savePool();
        saveNetwork();
        saveRequests();
    }

    void loadPool() {
        std::ifstream file(dataFile("ip_pool.txt"));
        std::string line;
        if (!std::getline(file, line)) return;
        std::string fields[2];
        if (split(line, '|', fields, 2) != 2) return;
        try {
            ipPool.configure(fields[0], std::stoi(fields[1]));
        } catch (...) {
            std::cout << "Saved IP pool could not be loaded. Configure it again as admin.\n";
        }
    }

    void loadDevices() {
        std::ifstream file(dataFile("devices.txt"));
        std::string line;
        while (std::getline(file, line)) {
            std::string fields[6];
            if (split(line, '|', fields, 6) < 6) continue;
            Device device;
            device.id = fields[0];
            device.name = fields[1];
            device.kind = fields[2];
            device.ip = fields[3];
            device.allocation = fields[4];
            device.whitelisted = fields[5] == "1";
            if (!devices.insert(device)) continue;
            if (!device.ip.empty() && !ipPool.allocateAddress(device.ip, device.id)) {
                Device* loaded = devices.search(device.id);
                if (loaded != nullptr) {
                    loaded->ip.clear();
                    loaded->allocation = "NONE";
                }
                std::cout << "A saved IP conflict was found for " << device.id
                          << "; its IP was cleared.\n";
            }
        }
    }

    void loadRequests() {
        std::ifstream file(dataFile("requests.txt"));
        std::string line;
        while (std::getline(file, line) && requestCount < MAX_REQUESTS) {
            std::string fields[5];
            if (split(line, '|', fields, 5) < 5) continue;
            try {
                requests[requestCount++] = {fields[0], fields[1], fields[2],
                                             fields[3], std::stoll(fields[4])};
            } catch (...) {
            }
        }
    }

    void addSampleNetwork() {
        network.addNode("PC001", "PC");
        network.addNode("PC002", "PC");
        network.addNode("SW1", "SWITCH");
        network.addNode("SW2", "SWITCH");
        network.addNode("R1", "ROUTER");
        network.addNode("FW1", "FIREWALL");
        network.addNode("APP1", "APP SERVER");
        network.addNode("APP2", "APP SERVER");
        network.addNode("DB1", "DATABASE");
        network.addConnection("PC001", "SW1", 1);
        network.addConnection("PC002", "SW1", 1);
        network.addConnection("SW1", "R1", 2);
        network.addConnection("SW1", "SW2", 2);
        network.addConnection("R1", "FW1", 2);
        network.addConnection("FW1", "APP1", 2);
        network.addConnection("SW2", "APP2", 3);
        network.addConnection("APP1", "DB1", 2);
        network.addConnection("APP2", "DB1", 4);
    }

    void loadNetwork() {
        std::ifstream file(dataFile("network.txt"));
        if (!file) {
            addSampleNetwork();
            saveNetwork();
            return;
        }
        std::string line;
        while (std::getline(file, line)) {
            std::string fields[4];
            int count = split(line, '|', fields, 4);
            try {
                if (count >= 3 && fields[0] == "N")
                    network.addNode(fields[1], fields[2]);
                else if (count >= 4 && fields[0] == "E")
                    network.addConnection(fields[1], fields[2], std::stoi(fields[3]));
            } catch (...) {
            }
        }
    }

    void loadAll() {
        ensureDataFolder();
        loadPool();
        loadDevices();
        loadRequests();
        loadNetwork();
    }

    void configureIPPool() {
        std::cout << "\n========== CONFIGURE IP POOL ==========\n";
        if (!ipPool.ready()) std::cout << "Enter an inclusive IPv4 range (maximum 256 addresses).\n";
        else ipPool.display();
        std::string first = ask("First IP address: ");
        std::string last = ask("Last IP address: ");
        unsigned long long firstNumber;
        unsigned long long lastNumber;
        if (!parseIPv4(first, firstNumber) || !parseIPv4(last, lastNumber) ||
            lastNumber < firstNumber || lastNumber - firstNumber + 1 > MAX_IP_ADDRESSES) {
            std::cout << "Invalid range. Check both IPv4 addresses and use 1 to 256 addresses.\n";
            return;
        }
        if (ipPool.freeCount() != ipPool.size()) {
            std::cout << "The pool cannot be changed while an address is allocated.\n";
            return;
        }
        for (int i = 0; i < requestCount; ++i) {
            if (requests[i].type == "STATIC_IP" && requests[i].status == "PENDING") {
                std::cout << "Resolve pending static-IP requests before changing the pool.\n";
                return;
            }
        }
        int count = static_cast<int>(lastNumber - firstNumber + 1);
        if (!ipPool.configure(first, count)) {
            std::cout << "The pool configuration was rejected.\n";
            return;
        }
        savePool();
        logEvent("Admin configured IP pool " + first + " to " + last);
        std::cout << "Pool configured: " << first << " through " << last
                  << " (" << count << " addresses).\n";
        ipPool.display();
    }

    void showAllocatedDevices() const {
        std::cout << "\n========== DEVICES WITH ALLOCATED IPs ==========\n";
        Device saved[MAX_DEVICES];
        int count = devices.copyToArray(saved, MAX_DEVICES);
        bool found = false;
        for (int i = 0; i < count; ++i) {
            if (saved[i].ip.empty()) continue;
            found = true;
            std::cout << saved[i].id << " | " << saved[i].ip << " | "
                      << saved[i].allocation << " | Database access: "
                      << (saved[i].whitelisted ? "Whitelisted" : "Not whitelisted") << '\n';
        }
        if (!found) std::cout << "No registered devices currently have an IP address.\n";
    }

    void allocateStaticRequests() {
        std::cout << "\n========== STATIC IP REQUESTS ==========\n";
        bool found = false;
        for (int i = 0; i < requestCount; ++i) {
            if (requests[i].type != "STATIC_IP" || requests[i].status != "PENDING") continue;
            found = true;
            std::cout << "Request " << i + 1 << ": " << requests[i].deviceId
                      << " wants " << requests[i].ipAddress << '\n';
            int decision = askNumber("1. Approve  2. Deny  0. Leave pending: ", 0, 2);
            if (decision == 0) continue;
            Device* device = devices.search(requests[i].deviceId);
            if (decision == 1 && device != nullptr && device->ip.empty() &&
                ipPool.isAvailable(requests[i].ipAddress)) {
                ipPool.allocateAddress(requests[i].ipAddress, device->id);
                device->ip = requests[i].ipAddress;
                device->allocation = "STATIC";
                requests[i].status = "APPROVED";
                std::cout << "Static IP assigned.\n";
                logEvent("Admin approved static IP " + device->id + " " + device->ip);
            } else {
                requests[i].status = "DENIED";
                std::cout << "Request denied: device or requested IP is no longer eligible.\n";
                logEvent("Static IP request denied for " + requests[i].deviceId);
            }
            saveAll();
        }
        if (!found) std::cout << "There are no pending static-IP requests.\n";
    }

    void whitelistDevice(Device& device) {
        if (device.whitelisted) {
            std::cout << device.id << " is already whitelisted.\n";
            return;
        }
        device.whitelisted = true;
        saveDevices();
        logEvent("Admin whitelisted device " + device.id);
        std::cout << "Database access permission granted to " << device.id << ".\n";
    }

    void manualWhitelist() {
        std::cout << "\n========== AVAILABLE DEVICES TO WHITELIST ==========\n";
        Device saved[MAX_DEVICES];
        int count = devices.copyToArray(saved, MAX_DEVICES);
        int shown = 0;
        for (int i = 0; i < count; ++i) {
            if (!saved[i].ip.empty() && !saved[i].whitelisted) {
                std::cout << saved[i].id << " | " << saved[i].ip << '\n';
                ++shown;
            }
        }
        if (shown == 0) {
            std::cout << "No allocated, non-whitelisted devices are available.\n";
            return;
        }
        std::string id = ask("Enter a device name to whitelist, or press Enter to cancel: ");
        if (id.empty()) return;
        Device* device = devices.search(id);
        if (device == nullptr || device->ip.empty()) {
            std::cout << "That device does not have an allocated IP.\n";
            return;
        }
        whitelistDevice(*device);
    }

    void reviewWhitelistRequests() {
        std::cout << "\n========== DATABASE ACCESS REQUESTS ==========\n";
        bool found = false;
        for (int i = 0; i < requestCount; ++i) {
            if (requests[i].type != "DATABASE" || requests[i].status != "PENDING") continue;
            found = true;
            std::cout << "Request " << i + 1 << ": " << requests[i].deviceId << '\n';
            int decision = askNumber("1. Approve  2. Deny  0. Leave pending: ", 0, 2);
            if (decision == 0) continue;
            Device* device = devices.search(requests[i].deviceId);
            if (decision == 1 && device != nullptr) {
                device->whitelisted = true;
                requests[i].status = "APPROVED";
                std::cout << "Approved. The device is now authorized for the simulated database.\n";
                logEvent("Admin approved database access for " + device->id);
            } else {
                requests[i].status = "DENIED";
                std::cout << "Request denied.\n";
                logEvent("Admin denied database access for " + requests[i].deviceId);
            }
            saveAll();
        }
        if (!found) std::cout << "There are no pending database-access requests.\n";
    }

    void createTopology() {
        while (true) {
            std::cout << "\n========== CREATE NETWORK TOPOLOGY ==========\n"
                         "1. Add node\n2. Add connection\n3. Remove node\n"
                         "4. Remove connection\n5. Show topology in terminal\n0. Return\n";
            int choice = askNumber("Enter your choice: ", 0, 5);
            if (choice == 0) return;
            if (choice == 1) {
                std::string id = ask("Node name/ID: ");
                std::string type = ask("Node type (PC, SWITCH, ROUTER, FIREWALL, APP SERVER, DATABASE): ");
                if (network.addNode(id, type)) {
                    saveNetwork();
                    logEvent("Admin added graph node " + id);
                    std::cout << "Node added.\n";
                } else std::cout << "Node was not added. Check duplicate name and capacity.\n";
            } else if (choice == 2) {
                std::string first = ask("First node: ");
                std::string second = ask("Second node: ");
                int cost = askNumber("Positive simulated connection cost: ", 1, 1000000);
                if (network.addConnection(first, second, cost)) {
                    saveNetwork();
                    logEvent("Admin added graph connection " + first + " to " + second);
                    std::cout << "Connection added.\n";
                } else std::cout << "Connection was not added. Check nodes, duplicate, and capacity.\n";
            } else if (choice == 3) {
                std::string id = ask("Node to remove: ");
                if (network.removeNode(id)) {
                    saveNetwork();
                    logEvent("Admin removed graph node " + id);
                    std::cout << "Node and its connections removed.\n";
                } else std::cout << "Node not found.\n";
            } else if (choice == 4) {
                std::string first = ask("First node: ");
                std::string second = ask("Second node: ");
                if (network.removeConnection(first, second)) {
                    saveNetwork();
                    logEvent("Admin removed graph connection " + first + " to " + second);
                    std::cout << "Connection removed.\n";
                } else std::cout << "Connection not found.\n";
            } else network.display();
        }
    }

    void showGraphAnalysis() {
        network.display();
        std::string source = ask("Source node for DFS/Dijkstra analysis (press Enter to skip): ");
        if (!source.empty()) {
            std::string target = ask("Target node (for example DB1): ");
            PathList paths = network.simplePaths(source, target);
            std::cout << "\nDFS simple paths from " << source << " to " << target << ":\n";
            if (paths.count == 0) std::cout << "No path found.\n";
            for (int i = 0; i < paths.count; ++i) {
                for (int j = 0; j < paths.lengths[i]; ++j)
                    std::cout << (j == 0 ? "" : " -> ") << paths.paths[i][j];
                std::cout << '\n';
            }
            Route route = network.shortestRoute(source, target);
            if (route.found) {
                std::cout << "Dijkstra minimum-cost route: ";
                for (int i = 0; i < route.length; ++i)
                    std::cout << (i == 0 ? "" : " -> ") << route.nodes[i];
                std::cout << " (cost " << route.totalCost << ")\n";
            } else {
                std::cout << "Dijkstra found no route.\n";
            }
            ComponentList component = network.connectedComponent(source);
            std::cout << "Nodes in the source's connected component: " << component.count << "\n";
        }
        CriticalResult critical = network.findCriticalParts();
        std::cout << "\nStructural articulation points: ";
        if (critical.pointCount == 0) std::cout << "None";
        for (int i = 0; i < critical.pointCount; ++i)
            std::cout << (i == 0 ? "" : ", ") << critical.points[i];
        std::cout << "\nStructural bridges: ";
        if (critical.bridgeCount == 0) std::cout << "None";
        for (int i = 0; i < critical.bridgeCount; ++i)
            std::cout << (i == 0 ? "" : ", ") << critical.bridgeFirst[i]
                      << "--" << critical.bridgeSecond[i];
        std::cout << "\nThese are graph chokepoints in the simulation, not detected software vulnerabilities.\n";
    }

    static std::string htmlEscape(const std::string& text) {
        std::string escaped;
        for (char character : text) {
            if (character == '&') escaped += "&amp;";
            else if (character == '<') escaped += "&lt;";
            else if (character == '>') escaped += "&gt;";
            else if (character == '\"') escaped += "&quot;";
            else if (character == '\'') escaped += "&#39;";
            else escaped += character;
        }
        return escaped;
    }

    bool exportGraphHTML(const std::string& outputPath) const {
        std::ofstream page(outputPath);
        if (!page) return false;

        const int width = 1100;
        const int height = 760;
        const double centerX = width / 2.0;
        const double centerY = height / 2.0;
        const double radiusX = 390.0;
        const double radiusY = 280.0;
        const int nodeCount = network.activeNodeCount();
        double nodeX[MAX_GRAPH_NODES];
        double nodeY[MAX_GRAPH_NODES];

        for (int activePosition = 0; activePosition < nodeCount; ++activePosition) {
            std::string id = network.nodeIdAt(activePosition);
            int graphIndex = 0;
            while (graphIndex < MAX_GRAPH_NODES && network.idAtIndex(graphIndex) != id)
                ++graphIndex;
            if (graphIndex == MAX_GRAPH_NODES) continue;
            double angle = -1.5707963267948966 +
                           (6.283185307179586 * activePosition / nodeCount);
            nodeX[graphIndex] = centerX + radiusX * std::cos(angle);
            nodeY[graphIndex] = centerY + radiusY * std::sin(angle);
        }

        page << "<!doctype html><html><head><meta charset=\"utf-8\">"
                "<title>CyberTrace Network Graph</title><style>"
                "body{margin:0;background:#f4f6fa;font-family:Arial,sans-serif;color:#172b4d}"
                "header{padding:18px 24px;background:#fff;border-bottom:1px solid #d9e0ea}"
                "h1{font-size:22px;margin:0 0 6px}p{margin:0;color:#526176}"
                "svg{display:block;width:100%;height:calc(100vh - 78px);min-height:500px}"
                ".edge{stroke:#718096;stroke-width:3}.edge-label{fill:#26364d;"
                "font-size:14px;font-weight:bold}.node{fill:#dceafe;stroke:#2563eb;stroke-width:2}"
                ".database{fill:#fce8d5;stroke:#d97706}.node-name{font-size:15px;"
                "font-weight:bold;fill:#172b4d;text-anchor:middle}.node-type{font-size:11px;"
                "fill:#526176;text-anchor:middle}</style></head><body>"
                "<header><h1>CyberTrace — Simulated Network Graph</h1>"
                "<p>Undirected connections; labels show example costs, not measured latency.</p></header>"
                "<svg viewBox=\"0 0 1100 760\" role=\"img\" aria-label=\"Network graph\">";

        Connection edge;
        for (int i = 0; network.connectionAt(i, edge); ++i) {
            double x1 = nodeX[edge.first];
            double y1 = nodeY[edge.first];
            double x2 = nodeX[edge.second];
            double y2 = nodeY[edge.second];
            double middleX = (x1 + x2) / 2.0;
            double middleY = (y1 + y2) / 2.0;
            page << "<line class=\"edge\" x1=\"" << x1 << "\" y1=\"" << y1
                 << "\" x2=\"" << x2 << "\" y2=\"" << y2 << "\"/>"
                 << "<rect x=\"" << middleX - 20 << "\" y=\"" << middleY - 13
                 << "\" width=\"40\" height=\"26\" rx=\"8\" fill=\"white\"/>"
                 << "<text class=\"edge-label\" x=\"" << middleX << "\" y=\""
                 << middleY + 5 << "\" text-anchor=\"middle\">" << edge.cost
                 << "</text>";
        }

        for (int activePosition = 0; activePosition < nodeCount; ++activePosition) {
            std::string id = network.nodeIdAt(activePosition);
            int graphIndex = 0;
            while (graphIndex < MAX_GRAPH_NODES && network.idAtIndex(graphIndex) != id)
                ++graphIndex;
            if (graphIndex == MAX_GRAPH_NODES) continue;
            std::string type = network.typeOf(id);
            bool database = type == "DATABASE" || id.rfind("DB", 0) == 0;
            page << "<ellipse class=\"node" << (database ? " database" : "")
                 << "\" cx=\"" << nodeX[graphIndex] << "\" cy=\"" << nodeY[graphIndex]
                 << "\" rx=\"68\" ry=\"34\"/>"
                 << "<text class=\"node-name\" x=\"" << nodeX[graphIndex] << "\" y=\""
                 << nodeY[graphIndex] - 3 << "\">" << htmlEscape(id) << "</text>"
                 << "<text class=\"node-type\" x=\"" << nodeX[graphIndex] << "\" y=\""
                 << nodeY[graphIndex] + 16 << "\">" << htmlEscape(type) << "</text>";
        }
        page << "</svg></body></html>";
        return true;
    }

    void displayGraphGUI() {
        showGraphAnalysis();
        std::string htmlPath = dataFile("graph_view.html");
        if (!exportGraphHTML(htmlPath)) {
            std::cout << "Could not write the graph display file.\n";
            return;
        }
        std::string command;
#ifdef _WIN32
        command = "start \"\" \"" + htmlPath + "\"";
#elif __APPLE__
        command = "open \"" + htmlPath + "\"";
#else
        command = "xdg-open \"" + htmlPath + "\"";
#endif
        std::cout << "Opening the graph in your default browser.\n";
        if (std::system(command.c_str()) != 0)
            std::cout << "The graph file was saved at " << htmlPath
                      << ". Open it in a browser to view the graph.\n";
    }

    void adminMenu() {
        while (true) {
            std::cout << "\n========== ADMIN / DEFENDER ==========\n"
                         "1. Configure IP Pool\n"
                         "2. View Devices with Allocated IPs\n"
                         "3. Allocate Static IP to a Requesting User\n"
                         "4. Manually Whitelist a Device\n"
                         "5. Review Whitelist Requests\n"
                         "6. Create Network Topology\n"
                         "7. Display Network Graph\n"
                         "8. Exit\n";
            int choice = askNumber("Enter your choice: ", 1, 8);
            if (choice == 1) configureIPPool();
            else if (choice == 2) showAllocatedDevices();
            else if (choice == 3) allocateStaticRequests();
            else if (choice == 4) manualWhitelist();
            else if (choice == 5) reviewWhitelistRequests();
            else if (choice == 6) createTopology();
            else if (choice == 7) displayGraphGUI();
            else return;
        }
    }

    void registerDevice() {
        std::cout << "\n========== REGISTER THIS DEVICE ==========\n";
        std::string id = ask("Enter a unique device name (example PC01): ");
        if (id.empty() || id.find('|') != std::string::npos) {
            std::cout << "Device name cannot be empty or contain '|'.\n";
            return;
        }
        if (devices.search(id) != nullptr) {
            std::cout << "That device is already registered.\n";
            return;
        }
        Device device;
        device.id = id;
        device.name = id;
        device.kind = "PC";
        device.allocation = "NONE";
        if (!devices.insert(device)) {
            std::cout << "Device registry is full.\n";
            return;
        }
        saveDevices();
        logEvent("User registered device " + id);
        std::cout << "Device registered. No IP or database permission has been assigned yet.\n";
    }

    Device* findRegisteredDevice() {
        std::string id = ask("Enter your registered device name: ");
        Device* device = devices.search(id);
        if (device == nullptr) std::cout << "Device is not registered. Register it first.\n";
        return device;
    }

    void allocateUserIP() {
        std::cout << "\n========== ALLOCATE AN IP ADDRESS ==========\n";
        Device* device = findRegisteredDevice();
        if (device == nullptr) return;
        if (!device->ip.empty()) {
            std::cout << "This device already has " << device->allocation << " IP " << device->ip << ".\n";
            return;
        }
        if (!ipPool.ready()) {
            std::cout << "The admin has not configured an IP pool yet.\n";
            return;
        }
        std::cout << "1. Get a Dynamic IP Address\n2. Request a Static IP Address\n0. Cancel\n";
        int choice = askNumber("Enter your choice: ", 0, 2);
        if (choice == 0) return;
        if (choice == 1) {
            std::string address = ipPool.allocateRandom(device->id, randomEngine);
            if (address.empty()) {
                std::cout << "No IP addresses are available.\n";
                return;
            }
            device->ip = address;
            device->allocation = "DYNAMIC";
            saveAll();
            logEvent("Dynamic IP " + address + " assigned to " + device->id);
            std::cout << "Dynamic IP assigned: " << address << '\n';
        } else {
            while (true) {
                std::string address = ask("Enter the static IP address you want, or type 0 to cancel: ");
                if (address == "0") return;
                unsigned long long ignored;
                if (!parseIPv4(address, ignored) || !ipPool.contains(address) ||
                    !ipPool.isAvailable(address) || hasPendingStaticIP(address)) {
                    std::cout << "That IP is invalid, outside the pool, unavailable, or already requested. Try again or type 0.\n";
                    continue;
                }
                if (!addRequest(device->id, "STATIC_IP", address, "PENDING")) {
                    std::cout << "Request list is full.\n";
                    return;
                }
                logEvent("Static IP request sent by " + device->id + " for " + address);
                std::cout << "Static IP request sent to the admin for approval.\n";
                return;
            }
        }
    }

    void requestDatabaseAccess() {
        std::cout << "\n========== REQUEST DATABASE ACCESS ==========\n";
        Device* device = findRegisteredDevice();
        if (device == nullptr) return;
        if (device->whitelisted) {
            std::cout << "This device is already authorized for simulated database access.\n";
            return;
        }
        if (hasPendingRequest(device->id, "DATABASE")) {
            std::cout << "A database-access request is already pending.\n";
            return;
        }
        if (!addRequest(device->id, "DATABASE", "", "PENDING")) {
            std::cout << "Request list is full.\n";
            return;
        }
        logEvent("Database access request sent by " + device->id);
        std::cout << "Request sent to the admin. Approval grants whitelist permission; a configured route to DB1 is still required.\n";
    }

    void requestHistory() {
        std::cout << "\n========== REQUEST HISTORY ==========\n";
        std::string id = ask("Enter your registered device name: ");
        if (devices.search(id) == nullptr) {
            std::cout << "Device is not registered.\n";
            return;
        }
        bool found = false;
        for (int i = 0; i < requestCount; ++i) {
            const Request& request = requests[i];
            if (request.deviceId != id) continue;
            found = true;
            std::cout << request.type << " | ";
            if (!request.ipAddress.empty()) std::cout << request.ipAddress << " | ";
            std::cout << request.status << " | " << timeText(request.createdAt) << '\n';
        }
        if (!found) std::cout << "No requests have been sent by this device.\n";
    }

    void userMenu() {
        while (true) {
            std::cout << "\n========== NORMAL USER ==========\n"
                         "1. Register This Device\n"
                         "2. Allocate an IP Address\n"
                         "3. Request Database Access\n"
                         "4. View Request History\n"
                         "5. Exit\n";
            int choice = askNumber("Enter your choice: ", 1, 5);
            if (choice == 1) registerDevice();
            else if (choice == 2) allocateUserIP();
            else if (choice == 3) requestDatabaseAccess();
            else if (choice == 4) requestHistory();
            else return;
        }
    }

public:
    void run() {
        loadAll();
        while (true) {
            std::cout << "\n========== CYBERTRACE ==========\n"
                         "1. Admin / Defender\n2. Normal User\n0. Exit\n";
            int choice = askNumber("Enter your choice: ", 0, 2);
            if (choice == 1) adminMenu();
            else if (choice == 2) userMenu();
            else {
                saveAll();
                std::cout << "CyberTrace data saved. Goodbye.\n";
                return;
            }
        }
    }
};

int main() {
    CyberTraceApp application;
    application.run();
    return 0;
}
