#pragma once

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>

namespace cybertrace {

const int MAX_GRAPH_NODES = 100;
const int MAX_GRAPH_CONNECTIONS = 1000;
const int MAX_DIRECTED_EDGES = MAX_GRAPH_CONNECTIONS * 2;
const int MAX_PATHS_TO_SHOW = 20;

struct Route {
    bool found;
    long long totalCost;
    int length;
    std::string nodes[MAX_GRAPH_NODES];

    Route() : found(false), totalCost(0), length(0) {}
};

struct PathList {
    int count;
    int lengths[MAX_PATHS_TO_SHOW];
    std::string paths[MAX_PATHS_TO_SHOW][MAX_GRAPH_NODES];

    PathList() : count(0) {}
};

struct ComponentList {
    int count;
    std::string nodes[MAX_GRAPH_NODES];

    ComponentList() : count(0) {}
};

struct CriticalResult {
    int pointCount;
    std::string points[MAX_GRAPH_NODES];
    int bridgeCount;
    std::string bridgeFirst[MAX_GRAPH_CONNECTIONS];
    std::string bridgeSecond[MAX_GRAPH_CONNECTIONS];

    CriticalResult() : pointCount(0), bridgeCount(0) {}
};

struct Connection {
    int first;
    int second;
    int cost;
};

class NetworkGraph {
private:
    struct Edge {
        int from;
        int to;
        int cost;
        int next;
        bool active;
    };

    std::string nodeIds[MAX_GRAPH_NODES];
    std::string nodeTypes[MAX_GRAPH_NODES];
    bool activeNode[MAX_GRAPH_NODES];
    int firstEdge[MAX_GRAPH_NODES];
    Edge edges[MAX_DIRECTED_EDGES];
    int nodeCount;
    int edgeCount;

    int findNode(const std::string& id) const {
        for (int i = 0; i < nodeCount; ++i)
            if (activeNode[i] && nodeIds[i] == id) return i;
        return -1;
    }

    void addDirectedEdge(int from, int to, int cost) {
        Edge& edge = edges[edgeCount];
        edge.from = from;
        edge.to = to;
        edge.cost = cost;
        edge.next = firstEdge[from];
        edge.active = true;
        firstEdge[from] = edgeCount;
        ++edgeCount;
    }

    void findPaths(int current, int target, bool visited[], int path[],
                   int pathLength, PathList& result) const {
        if (result.count >= MAX_PATHS_TO_SHOW) return;
        visited[current] = true;
        path[pathLength++] = current;

        if (current == target) {
            int slot = result.count++;
            result.lengths[slot] = pathLength;
            for (int i = 0; i < pathLength; ++i)
                result.paths[slot][i] = nodeIds[path[i]];
        } else {
            for (int edgeIndex = firstEdge[current]; edgeIndex != -1; edgeIndex = edges[edgeIndex].next) {
                const Edge& edge = edges[edgeIndex];
                if (edge.active && activeNode[edge.to] && !visited[edge.to])
                    findPaths(edge.to, target, visited, path, pathLength, result);
            }
        }

        visited[current] = false;
    }

    void findComponent(int current, bool visited[], int stack[], int& stackSize,
                       ComponentList& result) const {
        visited[current] = true;
        result.nodes[result.count++] = nodeIds[current];
        stack[stackSize++] = current;

        while (stackSize > 0) {
            int node = stack[--stackSize];
            for (int edgeIndex = firstEdge[node]; edgeIndex != -1; edgeIndex = edges[edgeIndex].next) {
                const Edge& edge = edges[edgeIndex];
                if (edge.active && activeNode[edge.to] && !visited[edge.to]) {
                    visited[edge.to] = true;
                    result.nodes[result.count++] = nodeIds[edge.to];
                    stack[stackSize++] = edge.to;
                }
            }
        }
    }

    void criticalDFS(int current, int parent, int discovery[], int low[],
                     bool articulation[], CriticalResult& result, int& timer) const {
        discovery[current] = low[current] = ++timer;
        int childCount = 0;

        for (int edgeIndex = firstEdge[current]; edgeIndex != -1; edgeIndex = edges[edgeIndex].next) {
            const Edge& edge = edges[edgeIndex];
            int next = edge.to;
            if (!edge.active || !activeNode[next]) continue;

            if (discovery[next] == 0) {
                ++childCount;
                criticalDFS(next, current, discovery, low, articulation, result, timer);
                low[current] = std::min(low[current], low[next]);

                if (parent != -1 && low[next] >= discovery[current])
                    articulation[current] = true;

                if (low[next] > discovery[current] &&
                    result.bridgeCount < MAX_GRAPH_CONNECTIONS) {
                    result.bridgeFirst[result.bridgeCount] =
                        nodeIds[std::min(current, next)];
                    result.bridgeSecond[result.bridgeCount] =
                        nodeIds[std::max(current, next)];
                    ++result.bridgeCount;
                }
            } else if (next != parent) {
                low[current] = std::min(low[current], discovery[next]);
            }
        }

        if (parent == -1 && childCount > 1) articulation[current] = true;
    }

    struct HeapItem {
        long long distance;
        int node;
    };

    void heapPush(HeapItem heap[], int& size, HeapItem item) const {
        int child = size++;
        heap[child] = item;
        while (child > 0) {
            int parent = (child - 1) / 2;
            if (heap[parent].distance <= heap[child].distance) break;
            HeapItem temporary = heap[parent];
            heap[parent] = heap[child];
            heap[child] = temporary;
            child = parent;
        }
    }

    HeapItem heapPop(HeapItem heap[], int& size) const {
        HeapItem smallest = heap[0];
        heap[0] = heap[size - 1];
        --size;
        int parent = 0;

        while (true) {
            int left = 2 * parent + 1;
            int right = 2 * parent + 2;
            int smallestIndex = parent;
            if (left < size && heap[left].distance < heap[smallestIndex].distance)
                smallestIndex = left;
            if (right < size && heap[right].distance < heap[smallestIndex].distance)
                smallestIndex = right;
            if (smallestIndex == parent) break;
            HeapItem temporary = heap[parent];
            heap[parent] = heap[smallestIndex];
            heap[smallestIndex] = temporary;
            parent = smallestIndex;
        }
        return smallest;
    }

public:
    NetworkGraph() : nodeCount(0), edgeCount(0) {
        for (int i = 0; i < MAX_GRAPH_NODES; ++i) {
            activeNode[i] = false;
            firstEdge[i] = -1;
        }
    }

    bool hasNode(const std::string& id) const { return findNode(id) != -1; }
    int activeNodeCount() const {
        int count = 0;
        for (int i = 0; i < nodeCount; ++i) if (activeNode[i]) ++count;
        return count;
    }
    int totalConnectionRecords() const { return edgeCount; }

    bool addNode(const std::string& id, const std::string& type) {
        if (id.empty() || hasNode(id) || nodeCount >= MAX_GRAPH_NODES) return false;
        nodeIds[nodeCount] = id;
        nodeTypes[nodeCount] = type;
        activeNode[nodeCount] = true;
        firstEdge[nodeCount] = -1;
        ++nodeCount;
        return true;
    }

    bool removeNode(const std::string& id) {
        int index = findNode(id);
        if (index == -1) return false;
        activeNode[index] = false;
        for (int i = 0; i < edgeCount; ++i)
            if (edges[i].from == index || edges[i].to == index) edges[i].active = false;
        return true;
    }

    std::string typeOf(const std::string& id) const {
        int index = findNode(id);
        return index == -1 ? "" : nodeTypes[index];
    }

    std::string nodeIdAt(int activePosition) const {
        int seen = 0;
        for (int i = 0; i < nodeCount; ++i) {
            if (!activeNode[i]) continue;
            if (seen == activePosition) return nodeIds[i];
            ++seen;
        }
        return "";
    }

    std::string idAtIndex(int index) const {
        if (index < 0 || index >= nodeCount || !activeNode[index]) return "";
        return nodeIds[index];
    }

    std::string typeAtIndex(int index) const {
        if (index < 0 || index >= nodeCount || !activeNode[index]) return "";
        return nodeTypes[index];
    }

    bool addConnection(const std::string& first, const std::string& second, int cost) {
        int a = findNode(first);
        int b = findNode(second);
        if (a == -1 || b == -1 || a == b || cost <= 0 ||
            edgeCount + 2 > MAX_DIRECTED_EDGES || connectionCost(first, second) != -1)
            return false;
        addDirectedEdge(a, b, cost);
        addDirectedEdge(b, a, cost);
        return true;
    }

    int connectionCost(const std::string& first, const std::string& second) const {
        int a = findNode(first);
        int b = findNode(second);
        if (a == -1 || b == -1) return -1;
        for (int i = firstEdge[a]; i != -1; i = edges[i].next)
            if (edges[i].active && edges[i].to == b) return edges[i].cost;
        return -1;
    }

    bool removeConnection(const std::string& first, const std::string& second) {
        int a = findNode(first);
        int b = findNode(second);
        if (a == -1 || b == -1) return false;
        bool removed = false;
        for (int i = 0; i < edgeCount; ++i) {
            if (edges[i].active &&
                ((edges[i].from == a && edges[i].to == b) ||
                 (edges[i].from == b && edges[i].to == a))) {
                edges[i].active = false;
                removed = true;
            }
        }
        return removed;
    }

    int connectionAt(int position, Connection& output) const {
        int seen = 0;
        for (int i = 0; i < edgeCount; ++i) {
            if (!edges[i].active || edges[i].from >= edges[i].to) continue;
            if (seen == position) {
                output.first = edges[i].from;
                output.second = edges[i].to;
                output.cost = edges[i].cost;
                return 1;
            }
            ++seen;
        }
        return 0;
    }

    void display() const {
        std::cout << "Nodes:\n";
        for (int i = 0; i < nodeCount; ++i)
            if (activeNode[i]) std::cout << "  " << nodeIds[i] << " [" << nodeTypes[i] << "]\n";

        std::cout << "Connections:\n";
        Connection connection;
        for (int i = 0; connectionAt(i, connection); ++i)
            std::cout << "  " << nodeIds[connection.first] << " -- "
                      << nodeIds[connection.second] << " (cost "
                      << connection.cost << ")\n";
    }

    Route shortestRoute(const std::string& source, const std::string& target) const {
        Route route;
        int start = findNode(source);
        int finish = findNode(target);
        if (start == -1 || finish == -1) return route;

        const long long INF = std::numeric_limits<long long>::max() / 4;
        long long distance[MAX_GRAPH_NODES];
        int parent[MAX_GRAPH_NODES];
        bool visited[MAX_GRAPH_NODES];
        HeapItem heap[MAX_DIRECTED_EDGES + MAX_GRAPH_NODES];
        int heapSize = 0;

        for (int i = 0; i < nodeCount; ++i) {
            distance[i] = INF;
            parent[i] = -1;
            visited[i] = false;
        }

        distance[start] = 0;
        heapPush(heap, heapSize, {0, start});

        while (heapSize > 0) {
            HeapItem item = heapPop(heap, heapSize);
            int current = item.node;
            if (item.distance != distance[current] || visited[current]) continue;
            visited[current] = true;
            if (current == finish) break;

            for (int edgeIndex = firstEdge[current]; edgeIndex != -1; edgeIndex = edges[edgeIndex].next) {
                const Edge& edge = edges[edgeIndex];
                if (!edge.active || !activeNode[edge.to]) continue;
                long long newDistance = distance[current] + edge.cost;
                if (newDistance < distance[edge.to]) {
                    distance[edge.to] = newDistance;
                    parent[edge.to] = current;
                    heapPush(heap, heapSize, {newDistance, edge.to});
                }
            }
        }

        if (distance[finish] == INF) return route;
        int reversePath[MAX_GRAPH_NODES];
        int pathLength = 0;
        for (int at = finish; at != -1; at = parent[at]) reversePath[pathLength++] = at;
        route.found = true;
        route.totalCost = distance[finish];
        route.length = pathLength;
        for (int i = 0; i < pathLength; ++i)
            route.nodes[i] = nodeIds[reversePath[pathLength - i - 1]];
        return route;
    }

    PathList simplePaths(const std::string& source, const std::string& target) const {
        PathList result;
        int start = findNode(source);
        int finish = findNode(target);
        if (start == -1 || finish == -1) return result;
        bool visited[MAX_GRAPH_NODES] = {};
        int path[MAX_GRAPH_NODES];
        findPaths(start, finish, visited, path, 0, result);
        return result;
    }

    ComponentList connectedComponent(const std::string& startId) const {
        ComponentList result;
        int start = findNode(startId);
        if (start == -1) return result;
        bool visited[MAX_GRAPH_NODES] = {};
        int stack[MAX_GRAPH_NODES];
        int stackSize = 0;
        findComponent(start, visited, stack, stackSize, result);
        return result;
    }

    CriticalResult findCriticalParts() const {
        CriticalResult result;
        int discovery[MAX_GRAPH_NODES] = {};
        int low[MAX_GRAPH_NODES] = {};
        bool articulation[MAX_GRAPH_NODES] = {};
        int timer = 0;

        for (int i = 0; i < nodeCount; ++i)
            if (activeNode[i] && discovery[i] == 0)
                criticalDFS(i, -1, discovery, low, articulation, result, timer);

        for (int i = 0; i < nodeCount; ++i)
            if (activeNode[i] && articulation[i])
                result.points[result.pointCount++] = nodeIds[i];
        return result;
    }
};

} // namespace cybertrace
