#pragma once

#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>

namespace cybertrace {

const int MAX_IP_ADDRESSES = 256;

class IPPool {
private:
    std::string addresses[MAX_IP_ADDRESSES];
    std::string allocatedTo[MAX_IP_ADDRESSES];
    int addressCount;
    std::string firstAddress;

    bool parseAddress(const std::string& address, unsigned long long& number) const {
        std::stringstream input(address);
        std::string part;
        number = 0;
        int partCount = 0;

        while (std::getline(input, part, '.')) {
            int octet;
            try {
                size_t used = 0;
                octet = std::stoi(part, &used);
                if (used != part.size() || octet < 0 || octet > 255) return false;
            } catch (...) {
                return false;
            }
            number = (number << 8) | static_cast<unsigned long long>(octet);
            ++partCount;
        }
        return partCount == 4;
    }

    std::string makeAddress(unsigned long long number) const {
        return std::to_string((number >> 24) & 255) + "." +
               std::to_string((number >> 16) & 255) + "." +
               std::to_string((number >> 8) & 255) + "." +
               std::to_string(number & 255);
    }

    int findAddress(const std::string& address) const {
        for (int i = 0; i < addressCount; ++i)
            if (addresses[i] == address) return i;
        return -1;
    }

public:
    IPPool() : addressCount(0) {}

    bool configure(const std::string& first, int count) {
        if (count < 1 || count > MAX_IP_ADDRESSES) return false;
        for (int i = 0; i < addressCount; ++i)
            if (!allocatedTo[i].empty()) return false;

        unsigned long long start;
        if (!parseAddress(first, start)) return false;
        if (start + static_cast<unsigned long long>(count) - 1 > 0xFFFFFFFFULL) return false;

        firstAddress = first;
        addressCount = count;
        for (int i = 0; i < count; ++i) {
            addresses[i] = makeAddress(start + i);
            allocatedTo[i].clear();
        }
        return true;
    }

    bool ready() const { return addressCount > 0; }
    int size() const { return addressCount; }
    int freeCount() const {
        int free = 0;
        for (int i = 0; i < addressCount; ++i)
            if (allocatedTo[i].empty()) ++free;
        return free;
    }
    std::string getFirstAddress() const { return firstAddress; }

    std::string allocate(const std::string& deviceId) {
        for (int i = 0; i < addressCount; ++i) {
            if (allocatedTo[i].empty()) {
                allocatedTo[i] = deviceId;
                return addresses[i];
            }
        }
        return "";
    }

    bool isAvailable(const std::string& address) const {
        int index = findAddress(address);
        return index >= 0 && allocatedTo[index].empty();
    }

    bool contains(const std::string& address) const {
        return findAddress(address) >= 0;
    }

    bool allocateAddress(const std::string& address, const std::string& deviceId) {
        int index = findAddress(address);
        if (index < 0 || !allocatedTo[index].empty()) return false;
        allocatedTo[index] = deviceId;
        return true;
    }

    std::string allocateRandom(const std::string& deviceId, std::mt19937& randomEngine) {
        int available[MAX_IP_ADDRESSES];
        int availableCount = 0;
        for (int i = 0; i < addressCount; ++i)
            if (allocatedTo[i].empty()) available[availableCount++] = i;
        if (availableCount == 0) return "";
        std::uniform_int_distribution<int> choose(0, availableCount - 1);
        int index = available[choose(randomEngine)];
        allocatedTo[index] = deviceId;
        return addresses[index];
    }

    bool release(const std::string& address, const std::string& deviceId) {
        int index = findAddress(address);
        if (index == -1 || allocatedTo[index] != deviceId) return false;
        allocatedTo[index].clear();
        return true;
    }

    void restoreAllocation(const std::string& address, const std::string& deviceId) {
        int index = findAddress(address);
        if (index != -1 && allocatedTo[index].empty())
            allocatedTo[index] = deviceId;
    }

    void display() const {
        if (!ready()) {
            std::cout << "IP pool is not configured.\n";
            return;
        }
        std::cout << "Pool has " << addressCount << " addresses; "
                  << freeCount() << " available.\n";
        for (int i = 0; i < addressCount; ++i) {
            std::cout << "  " << std::left << std::setw(16) << addresses[i];
            if (allocatedTo[i].empty()) std::cout << "AVAILABLE\n";
            else std::cout << "ALLOCATED to " << allocatedTo[i] << '\n';
        }
    }
};

} // namespace cybertrace
