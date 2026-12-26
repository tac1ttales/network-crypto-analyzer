#include "pcap_library.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <stdexcept>

namespace {

// The parts of pcap.h that we use. The layouts are a stable public interface.
struct pcap_t;
struct PcapAddress {
    PcapAddress* next;
    sockaddr* address;
    sockaddr *netmask, *broadcast, *destination;
};
struct PcapDevice {
    PcapDevice* next;
    char* name;
    char* description;
    PcapAddress* addresses;
    uint32_t flags;
};
struct PcapHeader {
    timeval time;
    uint32_t captured, original;
};
struct PcapStats {
    unsigned received, dropped, dropped_by_interface;
    unsigned extra[8]; // some Windows versions write more fields
};
constexpr size_t kErrorSize = 256;

#ifdef _WIN32
constexpr const char* kMissing =
    "live capture needs Npcap, a free driver from https://npcap.com (Wireshark installs it too)";

void* open_library() {
    // Npcap lives in its own folder under System32. The full path is used so that
    // a planted wpcap.dll in the current folder is never loaded.
    char system[MAX_PATH];
    UINT size = GetSystemDirectoryA(system, sizeof system);
    if (size == 0 || size >= sizeof system) return nullptr;
    std::string path = std::string(system) + "\\Npcap\\wpcap.dll";
    return reinterpret_cast<void*>(
        LoadLibraryExA(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH));
}
void* find_symbol(void* library, const char* name) {
    return reinterpret_cast<void*>(GetProcAddress(reinterpret_cast<HMODULE>(library), name));
}
#else
constexpr const char* kMissing =
    "live capture needs libpcap (on Ubuntu or Debian: sudo apt install libpcap0.8)";

void* open_library() {
    for (const char* name : {"libpcap.so.1", "libpcap.so.0.8", "/usr/lib/libpcap.A.dylib"})
        if (void* library = dlopen(name, RTLD_NOW)) return library;
    return nullptr;
}
void* find_symbol(void* library, const char* name) { return dlsym(library, name); }
#endif

struct Library {
    int (*findalldevs)(PcapDevice**, char*);
    void (*freealldevs)(PcapDevice*);
    pcap_t* (*create)(const char*, char*);
    int (*set_snaplen)(pcap_t*, int);
    int (*set_timeout)(pcap_t*, int);
    int (*set_buffer_size)(pcap_t*, int);
    int (*activate)(pcap_t*);
    int (*setnonblock)(pcap_t*, int, char*);
    int (*datalink)(pcap_t*);
    int (*next_ex)(pcap_t*, PcapHeader**, const uint8_t**);
    int (*stats)(pcap_t*, PcapStats*);
    char* (*geterr)(pcap_t*);
    void (*close)(pcap_t*);

    Library() {
        void* library = open_library();
        if (!library) throw std::runtime_error(kMissing);
        load(library, findalldevs, "pcap_findalldevs");
        load(library, freealldevs, "pcap_freealldevs");
        load(library, create, "pcap_create");
        load(library, set_snaplen, "pcap_set_snaplen");
        load(library, set_timeout, "pcap_set_timeout");
        load(library, set_buffer_size, "pcap_set_buffer_size");
        load(library, activate, "pcap_activate");
        load(library, setnonblock, "pcap_setnonblock");
        load(library, datalink, "pcap_datalink");
        load(library, next_ex, "pcap_next_ex");
        load(library, stats, "pcap_stats");
        load(library, geterr, "pcap_geterr");
        load(library, close, "pcap_close");
    }

    template <typename Function>
    static void load(void* library, Function& function, const char* name) {
        function = reinterpret_cast<Function>(find_symbol(library, name));
        if (!function) throw std::runtime_error(std::string("capture library lacks ") + name);
    }
};

const Library& pcap() {
    static const Library library;
    return library;
}

std::string address_text(const sockaddr* address) {
    char text[INET6_ADDRSTRLEN] = {};
    if (address && address->sa_family == AF_INET)
        inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(address)->sin_addr, text,
                  sizeof text);
    if (address && address->sa_family == AF_INET6)
        inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr, text,
                  sizeof text);
    return text;
}

} // namespace

std::vector<Device> find_devices() {
    char error[kErrorSize] = {};
    PcapDevice* list = nullptr;
    if (pcap().findalldevs(&list, error) != 0)
        throw std::runtime_error(std::string("cannot list network devices: ") + error);
    std::vector<Device> devices;
    for (PcapDevice* item = list; item; item = item->next) {
        Device device{item->name, item->description ? item->description : "", {}};
        for (PcapAddress* a = item->addresses; a; a = a->next) {
            std::string text = address_text(a->address);
            if (!text.empty()) device.addresses.push_back(text);
        }
        devices.push_back(std::move(device));
    }
    pcap().freealldevs(list);
    return devices;
}

struct LiveCapture::Handle {
    pcap_t* pcap = nullptr;
    uint32_t link_type = 0;
    ~Handle() {
        if (pcap) ::pcap().close(pcap);
    }
};

LiveCapture::LiveCapture(const std::string& device) : handle_(std::make_unique<Handle>()) {
    const Library& lib = pcap();
    char error[kErrorSize] = {};
    handle_->pcap = lib.create(device.c_str(), error);
    if (!handle_->pcap) throw std::runtime_error("cannot open " + device + ": " + error);

    // Promiscuous mode stays off, so this sees only this computer's own traffic.
    lib.set_snaplen(handle_->pcap, 262144);
    lib.set_timeout(handle_->pcap, 100);
    // Packets wait in this buffer while we are busy with earlier ones.
    lib.set_buffer_size(handle_->pcap, 16 << 20);
    if (lib.activate(handle_->pcap) < 0) {
#ifdef _WIN32
        const char* advice = "\nTry again from a terminal opened with \"Run as administrator\".";
#else
        const char* advice = "\nCapturing needs admin rights: try again with sudo.";
#endif
        throw std::runtime_error("cannot capture on " + device + ": " +
                                 lib.geterr(handle_->pcap) + advice);
    }
    if (lib.setnonblock(handle_->pcap, 1, error) != 0)
        throw std::runtime_error(std::string("cannot set up capture: ") + error);
    handle_->link_type = static_cast<uint32_t>(lib.datalink(handle_->pcap));
}

LiveCapture::~LiveCapture() = default;

std::optional<RawPacket> LiveCapture::next() {
    PcapHeader* header = nullptr;
    const uint8_t* data = nullptr;
    int result = pcap().next_ex(handle_->pcap, &header, &data);
    if (result == 0) return std::nullopt;
    if (result < 0)
        throw std::runtime_error(std::string("capture stopped: ") + pcap().geterr(handle_->pcap));
    double time = static_cast<double>(header->time.tv_sec) + header->time.tv_usec / 1e6;
    return RawPacket{time, handle_->link_type, header->original,
                     Bytes(data, data + header->captured)};
}

size_t LiveCapture::dropped() const {
    PcapStats stats{};
    return pcap().stats(handle_->pcap, &stats) == 0 ? stats.dropped : 0;
}
