#pragma once

#include <algorithm>
#include <iostream>
#include <string>

namespace cybertrace {

const int MAX_DEVICES = 1000;

struct Device {
    std::string id;
    std::string name;
    std::string kind;
    std::string ip;
    std::string allocation; // NONE, STATIC, or DYNAMIC
    bool whitelisted;

    Device()
        : allocation("NONE"), whitelisted(false) {}
};

class DeviceAVL {
private:
    struct Node {
        Device data;
        int height;
        Node* left;
        Node* right;

        Node(const Device& device)
            : data(device), height(1), left(nullptr), right(nullptr) {}
    };

    Node* root;
    int deviceCount;

    int height(Node* node) const {
        return node == nullptr ? 0 : node->height;
    }

    int balanceFactor(Node* node) const {
        if (node == nullptr) return 0;
        return height(node->left) - height(node->right);
    }

    void updateHeight(Node* node) {
        node->height = 1 + std::max(height(node->left), height(node->right));
    }

    Node* rotateRight(Node* oldRoot) {
        Node* newRoot = oldRoot->left;
        Node* middleSubtree = newRoot->right;

        newRoot->right = oldRoot;
        oldRoot->left = middleSubtree;

        updateHeight(oldRoot);
        updateHeight(newRoot);
        return newRoot;
    }

    Node* rotateLeft(Node* oldRoot) {
        Node* newRoot = oldRoot->right;
        Node* middleSubtree = newRoot->left;

        newRoot->left = oldRoot;
        oldRoot->right = middleSubtree;

        updateHeight(oldRoot);
        updateHeight(newRoot);
        return newRoot;
    }

    Node* balance(Node* node) {
        if (node == nullptr) return nullptr;
        updateHeight(node);
        int factor = balanceFactor(node);

        if (factor > 1) {
            if (balanceFactor(node->left) < 0)
                node->left = rotateLeft(node->left); // Left-right case
            return rotateRight(node);                // Left-left case
        }
        if (factor < -1) {
            if (balanceFactor(node->right) > 0)
                node->right = rotateRight(node->right); // Right-left case
            return rotateLeft(node);                    // Right-right case
        }
        return node;
    }

    Node* insertNode(Node* node, const Device& device) {
        if (node == nullptr) return new Node(device);

        if (device.id < node->data.id)
            node->left = insertNode(node->left, device);
        else if (device.id > node->data.id)
            node->right = insertNode(node->right, device);
        else {
            node->data = device;
            return node;
        }
        return balance(node);
    }

    Node* smallestNode(Node* node) const {
        while (node != nullptr && node->left != nullptr) node = node->left;
        return node;
    }

    Node* removeNode(Node* node, const std::string& id, bool& removed) {
        if (node == nullptr) return nullptr;

        if (id < node->data.id) {
            node->left = removeNode(node->left, id, removed);
        } else if (id > node->data.id) {
            node->right = removeNode(node->right, id, removed);
        } else {
            removed = true;
            if (node->left == nullptr) {
                Node* rightChild = node->right;
                delete node;
                return rightChild;
            }
            if (node->right == nullptr) {
                Node* leftChild = node->left;
                delete node;
                return leftChild;
            }

            Node* next = smallestNode(node->right);
            node->data = next->data;
            bool successorRemoved = false;
            node->right = removeNode(node->right, next->data.id, successorRemoved);
        }
        return balance(node);
    }

    void printInOrder(Node* node) const {
        if (node == nullptr) return;
        printInOrder(node->left);
        const Device& d = node->data;
        std::cout << d.id << " | " << d.name << " | " << d.kind << " | "
                  << (d.ip.empty() ? "No IP" : d.ip) << " | "
                  << d.allocation << " | "
                  << (d.whitelisted ? "Authorized" : "Not authorized") << '\n';
        printInOrder(node->right);
    }

    void copyInOrder(Node* node, Device output[], int& used, int limit) const {
        if (node == nullptr || used >= limit) return;
        copyInOrder(node->left, output, used, limit);
        if (used < limit) output[used++] = node->data;
        copyInOrder(node->right, output, used, limit);
    }

    void destroy(Node* node) {
        if (node == nullptr) return;
        destroy(node->left);
        destroy(node->right);
        delete node;
    }

public:
    DeviceAVL() : root(nullptr), deviceCount(0) {}
    ~DeviceAVL() { destroy(root); }

    Device* search(const std::string& id) const {
        Node* current = root;
        while (current != nullptr) {
            if (id == current->data.id) return &current->data;
            if (id < current->data.id) current = current->left;
            else current = current->right;
        }
        return nullptr;
    }

    bool insert(const Device& device) {
        if (search(device.id) == nullptr) {
            if (deviceCount >= MAX_DEVICES) return false;
            ++deviceCount;
        }
        root = insertNode(root, device);
        return true;
    }

    bool remove(const std::string& id) {
        bool removed = false;
        root = removeNode(root, id, removed);
        if (removed) --deviceCount;
        return removed;
    }

    int size() const { return deviceCount; }
    void display() const { printInOrder(root); }

    int copyToArray(Device output[], int limit) const {
        int used = 0;
        copyInOrder(root, output, used, limit);
        return used;
    }
};

} // namespace cybertrace
