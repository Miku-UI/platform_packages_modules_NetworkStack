/*
 * Copyright 2019, The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "NetworkStackUtils-JNI"

#include <android/api-level.h>
#include <android/file_descriptor_jni.h>
#include <dlfcn.h>
#include <errno.h>
#include <jni.h>
#include <linux/filter.h>
#include <linux/if_arp.h>
#include <nativehelper/JNIHelp.h>
#include <nativehelper/ScopedUtfChars.h>
#include <nativehelper/scoped_primitive_array.h>
#include <net/if.h>
#include <netinet/ether.h>
#include <netinet/icmp6.h>
#include <netinet/igmp.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <stdlib.h>
#include <sys/system_properties.h>
// AID_* constants are stable Android IDs.
// Synced from
// system/core/libcutils/include/private/android_filesystem_config.h. They are
// defined locally here to avoid a dependency on platform-private headers since
// this mainline JNI library is built against the SDK.
#define AID_ROOT 0
#define AID_SYSTEM 1000
#define AID_NETWORK_STACK 1073

#include <android/log.h>
#include <bpf/BpfClassic.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>

#include "net_apf.h"

namespace android {

constexpr const char NETWORKSTACKUTILS_PKG_NAME[] =
    "com/android/networkstack/util/NetworkStackUtils";

static const uint16_t kDhcpClientPort = 68;

static bool checkLenAndCopy(JNIEnv *env, const jbyteArray &addr, int len, void *dst) {
    if (env->GetArrayLength(addr) != len) return false;
    env->GetByteArrayRegion(addr, 0, len, reinterpret_cast<jbyte *>(dst));
    return true;
}

static void jniThrowNLException(JNIEnv *env, const char *funcName, int error) {
    if (error == -NLE_OPNOTSUPP) {
        jniThrowExceptionFmt(env, "java/lang/UnsupportedOperationException",
                             "%s not supported: %s", funcName, nl_geterror(error));
        return;
    }
    jniThrowExceptionFmt(env, "java/io/IOException", "%s failed: %s", funcName, nl_geterror(error));
}

static void network_stack_utils_addArpEntry(JNIEnv *env, jclass clazz, jbyteArray ethAddr,
                                            jbyteArray ipv4Addr, jstring ifname, jobject javaFd) {
    arpreq req = {};
    sockaddr_in &netAddrStruct = *reinterpret_cast<sockaddr_in *>(&req.arp_pa);
    sockaddr &ethAddrStruct = req.arp_ha;

    ethAddrStruct.sa_family = ARPHRD_ETHER;
    if (!checkLenAndCopy(env, ethAddr, ETH_ALEN, ethAddrStruct.sa_data)) {
        jniThrowException(env, "java/io/IOException", "Invalid ethAddr length");
        return;
    }

    netAddrStruct.sin_family = AF_INET;
    if (!checkLenAndCopy(env, ipv4Addr, sizeof(in_addr), &netAddrStruct.sin_addr)) {
        jniThrowException(env, "java/io/IOException", "Invalid ipv4Addr length");
        return;
    }

    int ifUtf8Len = env->GetStringUTFLength(ifname);
    // IFNAMSIZ includes the terminating NULL character
    if (ifUtf8Len >= IFNAMSIZ) {
        jniThrowException(env, "java/io/IOException", "ifname too long");
        return;
    }
    int ifLen = env->GetStringLength(ifname);
    env->GetStringUTFRegion(ifname, 0, ifLen, req.arp_dev);
    req.arp_dev[ifUtf8Len] = '\0';

    req.arp_flags = ATF_COM;  // Completed entry (ha valid)
    int fd = AFileDescriptor_getFd(env, javaFd);
    if (fd < 0) {
        jniThrowExceptionFmt(env, "java/io/IOException", "Invalid file descriptor");
        return;
    }

    // See also: man 7 arp
    if (ioctl(fd, SIOCSARP, &req)) {
        jniThrowExceptionFmt(env, "java/io/IOException", "ioctl error: %s", strerror(errno));
        return;
    }
}

// fd is a "socket(AF_PACKET, SOCK_RAW, ETH_P_IP)"
// which guarantees packets already have skb->protocol == htons(ETH_P_IP)
static void network_stack_utils_attachDhcpFilter(JNIEnv *env, jclass clazz, jobject javaFd) {
    // clang-format off
    static sock_filter filter_code[] = {
        // Check the protocol is UDP.
        BPF_LOAD_IPV4_U8(protocol),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_UDP),

        // Check this is not a fragment.
        BPF_LOAD_IPV4_BE16(frag_off),
        BPF2_REJECT_IF_ANY_MASKED_BITS_SET(IP_MF | IP_OFFMASK),

        // Get the IP header length.
        BPF_LOADX_NET_RELATIVE_IPV4_HLEN,

        // Check the destination port.
        BPF_LOAD_NETX_RELATIVE_DST_PORT,
        BPF2_REJECT_IF_NOT_EQUAL(kDhcpClientPort),

        BPF_ACCEPT,
    };
    // clang-format on
    const sock_fprog filter = {
        sizeof(filter_code) / sizeof(filter_code[0]),
        filter_code,
    };

    int fd = AFileDescriptor_getFd(env, javaFd);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0) {
        jniThrowErrnoException(env, "setsockopt(SO_ATTACH_FILTER)", errno);
    }
}

// fd is a "socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)"
static void network_stack_utils_attachEgressMulticastReportFilter(JNIEnv *env, jclass clazz,
                                                                  jobject javaFd) {
    // clang-format off
    static sock_filter filter_code[] = {
        // Check if skb->pkt_type is PACKET_OUTGOING
        BPF_LOAD_SKB_PKTTYPE,
        BPF2_REJECT_IF_NOT_EQUAL(PACKET_OUTGOING),

        // If IPv4: (otherwise jump to the 'IPv6 ...' below)
        // Check if skb->protocol is ETH_P_IP
        BPF_LOAD_SKB_PROTOCOL,
        // Jump over instructions after this and before IPv6 handling section
        BPF_JUMP_IF_NOT_EQUAL(ETH_P_IP, 15),

        // Check the protocol is IGMP.
        BPF_LOAD_IPV4_U8(protocol),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_IGMP),

        // Check this is not a fragment.
        BPF_LOAD_IPV4_BE16(frag_off),
        BPF2_REJECT_IF_ANY_MASKED_BITS_SET(IP_MF | IP_OFFMASK),

        // Get the IP header length.
        BPF_LOADX_NET_RELATIVE_IPV4_HLEN,

        // Check if IGMPv2/IGMPv3 join/leave message.
        BPF_LOAD_NETX_RELATIVE_IGMP_TYPE,
        BPF2_ACCEPT_IF_EQUAL(IGMPV2_HOST_MEMBERSHIP_REPORT),
        BPF2_ACCEPT_IF_EQUAL(IGMP_HOST_LEAVE_MESSAGE),
        BPF2_ACCEPT_IF_EQUAL(IGMPV3_HOST_MEMBERSHIP_REPORT),
        BPF_REJECT,

        // IPv6 ...
        // Check if skb->protocol is ETH_P_IPV6
        BPF2_REJECT_IF_NOT_EQUAL(ETH_P_IPV6),

        BPF_LOADX_CONSTANT_IPV6_HLEN,

        // Check IPv6 Next Header is HOPOPTS
        BPF_LOAD_IPV6_U8(nexthdr),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_HOPOPTS),

        // Check if HOPOPTS is ICMPv6
        BPF_LOAD_NETX_RELATIVE_V6EXTHDR_NEXTHDR,
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_ICMPV6),

        // Skip the IPv6 extension header
        BPF3_LOAD_NETX_RELATIVE_V6EXTHDR_LEN,
        BPF2_ADD_A_TO_X,

        // Check if MLDv1/MLDv2 report message
        BPF_LOAD_NETX_RELATIVE_MLD_TYPE,
        BPF2_ACCEPT_IF_EQUAL(MLD_LISTENER_REPORT),
        BPF2_ACCEPT_IF_EQUAL(MLD_LISTENER_DONE),
        BPF2_ACCEPT_IF_EQUAL(MLDV2_LISTENER_REPORT),
        BPF_REJECT
    };
    // clang-format on
    static const sock_fprog filter = {
        sizeof(filter_code) / sizeof(filter_code[0]),
        filter_code,
    };

    int fd = AFileDescriptor_getFd(env, javaFd);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0) {
        jniThrowErrnoException(env, "setsockopt(SO_ATTACH_FILTER)", errno);
    }
}

// fd is a "socket(AF_PACKET, SOCK_RAW, ETH_P_IPV6)"
// which guarantees packets already have skb->protocol == htons(ETH_P_IPV6)
static void network_stack_utils_attachRaFilter(JNIEnv *env, jclass clazz, jobject javaFd) {
    // clang-format off
    static sock_filter filter_code[] = {
        BPF_LOADX_CONSTANT_IPV6_HLEN,

        // Check IPv6 Next Header is ICMPv6.
        BPF_LOAD_IPV6_U8(nexthdr),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_ICMPV6),

        // Check ICMPv6 type is Router Advertisement.
        BPF_LOAD_NETX_RELATIVE_ICMP_TYPE,
        BPF2_REJECT_IF_NOT_EQUAL(ND_ROUTER_ADVERT),

        BPF_ACCEPT,
    };
    // clang-format on
    static const sock_fprog filter = {
        sizeof(filter_code) / sizeof(filter_code[0]),
        filter_code,
    };

    int fd = AFileDescriptor_getFd(env, javaFd);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0) {
        jniThrowErrnoException(env, "setsockopt(SO_ATTACH_FILTER)", errno);
    }
}

// TODO: Move all this filter code into libnetutils.
// fd is a "socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)"
static void network_stack_utils_attachControlPacketFilter(JNIEnv *env, jclass clazz,
                                                          jobject javaFd) {
    // Capture all:
    //     - ARPs
    //     - DHCPv4 packets
    //     - Router Advertisements & Solicitations
    //     - Neighbor Advertisements & Solicitations
    //
    // tcpdump:
    //     arp or
    //     '(ip and udp port 68)' or
    //     '(icmp6 and ip6[40] >= 133 and ip6[40] <= 136)'
    // clang-format off
    static sock_filter filter_code[] = {
        // Load the ethertype from skb->protocol
        BPF_LOAD_SKB_PROTOCOL,

        // Accept all ARP.
        // TODO: Figure out how to better filter ARPs on noisy networks.
        BPF2_ACCEPT_IF_EQUAL(ETHERTYPE_ARP),

        // If IPv4:  (otherwise jump to the 'IPv6 ...' below)
        BPF_JUMP_IF_NOT_EQUAL(ETHERTYPE_IP, 14),

        // Check the protocol is UDP.
        BPF_LOAD_IPV4_U8(protocol),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_UDP),

        // Check this is not a fragment.
        BPF_LOAD_IPV4_BE16(frag_off),
        BPF2_REJECT_IF_ANY_MASKED_BITS_SET(IP_MF | IP_OFFMASK),

        // Get the IP header length.
        BPF_LOADX_NET_RELATIVE_IPV4_HLEN,

        // Check the source port.
        BPF_LOAD_NETX_RELATIVE_SRC_PORT,
        BPF2_ACCEPT_IF_EQUAL(kDhcpClientPort),

        // Check the destination port.
        BPF_LOAD_NETX_RELATIVE_DST_PORT,
        BPF2_ACCEPT_IF_EQUAL(kDhcpClientPort),

        // Reject any other UDPv4
        BPF_REJECT,

        // IPv6 ...
        BPF2_REJECT_IF_NOT_EQUAL(ETHERTYPE_IPV6),
        // Assume standard, 40-byte, extension header-less ipv6 packet
        BPF_LOADX_CONSTANT_IPV6_HLEN,
        // ... check IPv6 Next Header is ICMPv6 (ignore fragments), ...
        BPF_LOAD_IPV6_U8(nexthdr),
        BPF2_REJECT_IF_NOT_EQUAL(IPPROTO_ICMPV6),
        // ... and check the ICMPv6 type is one of RS/RA/NS/NA.
        BPF_LOAD_NETX_RELATIVE_ICMP_TYPE,
        BPF3_REJECT_IF_NOT_IN_RANGE(ND_ROUTER_SOLICIT, ND_NEIGHBOR_ADVERT),

        BPF_ACCEPT,
    };
    // clang-format on
    static const sock_fprog filter = {
        sizeof(filter_code) / sizeof(filter_code[0]),
        filter_code,
    };

    int fd = AFileDescriptor_getFd(env, javaFd);
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) != 0) {
        jniThrowErrnoException(env, "setsockopt(SO_ATTACH_FILTER)", errno);
    }
}

class ScopedNlSock {
    struct nl_sock *sock;

    // disallow copy/assignment
    ScopedNlSock(const ScopedNlSock &) = delete;
    ScopedNlSock &operator=(const ScopedNlSock &) = delete;

  public:
    ScopedNlSock() : sock(nl_socket_alloc()) {}
    ~ScopedNlSock() {
        if (sock) nl_socket_free(sock);
    }
    operator struct nl_sock *() const { return sock; }
};

class ScopedNlMsg {
    struct nl_msg *msg;

    // disallow copy/assignment
    ScopedNlMsg(const ScopedNlMsg &) = delete;
    ScopedNlMsg &operator=(const ScopedNlMsg &) = delete;

  public:
    ScopedNlMsg() : msg(nlmsg_alloc_size(16384)) {}
    ~ScopedNlMsg() {
        if (msg) nlmsg_free(msg);
    }
    operator struct nl_msg *() const { return msg; }
};

static int apf_family_id = -1;

class ApfNetlinkRequest {
  public:
    ApfNetlinkRequest(JNIEnv *env, const char *funcName, jstring ifname, int cmd, int flags = 0)
        : mEnv(env), mFuncName(funcName), mOk(false) {
        if (apf_family_id < 0) {
            jniThrowExceptionFmt(env, "java/lang/UnsupportedOperationException", "%s not supported",
                                 funcName);
            return;
        }

        ScopedUtfChars ifname_chars(env, ifname);
        if (!ifname_chars.c_str()) return;
        int ifindex = if_nametoindex(ifname_chars.c_str());
        if (ifindex == 0) {
            jniThrowErrnoException(env, "if_nametoindex", errno);
            return;
        }

        if (!mSock) {
            jniThrowErrnoException(env, funcName, ENOMEM);
            return;
        }
        int rv = genl_connect(mSock);
        if (rv < 0) {
            jniThrowNLException(env, funcName, rv);
            return;
        }

        if (!mMsg) {
            jniThrowErrnoException(env, funcName, ENOMEM);
            return;
        }

        if (!genlmsg_put(mMsg, NL_AUTO_PID, NL_AUTO_SEQ, apf_family_id, 0, NLM_F_REQUEST | flags,
                         cmd, APF_FAMILY_VERSION)) {
            jniThrowErrnoException(env, funcName, ENOMEM);
            return;
        }

        mOk = true;
        putU32(APF_ATTR_IFINDEX, ifindex);
    }

    explicit operator bool() const { return mOk; }

    ApfNetlinkRequest &put(int attr, const void *data, int len) {
        return doPut<nla_put>(attr, len, data);
    }

    ApfNetlinkRequest &putU8(int attr, uint8_t val) { return doPut<nla_put_u8>(attr, val); }

    ApfNetlinkRequest &putS16(int attr, int16_t val) { return doPut<nla_put_s16>(attr, val); }

    ApfNetlinkRequest &putU32(int attr, uint32_t val) { return doPut<nla_put_u32>(attr, val); }

    ApfNetlinkRequest &putS32(int attr, int32_t val) { return doPut<nla_put_s32>(attr, val); }

    bool sendAndRecv(nl_recvmsg_msg_cb_t cb = nullptr, void *arg = nullptr) {
        if (!mOk) return false;
        if (cb) {
            nl_socket_modify_cb(mSock, NL_CB_VALID, NL_CB_CUSTOM, cb, arg);
        }
        int rv = nl_send_auto(mSock, mMsg);
        if (rv < 0) {
            jniThrowNLException(mEnv, mFuncName, rv);
            return false;
        }
        rv = nl_recvmsgs_default(mSock);
        if (mEnv->ExceptionCheck()) return false;
        if (rv < 0) {
            jniThrowNLException(mEnv, mFuncName, rv);
            return false;
        }
        return true;
    }

  private:
    template <auto Func, typename... Args>
    ApfNetlinkRequest &doPut(int attr, Args... args) {
        if (!mOk) return *this;
        int rv = Func(mMsg, attr, args...);
        if (rv < 0) {
            jniThrowNLException(mEnv, mFuncName, rv);
            mOk = false;
        }
        return *this;
    }

    JNIEnv *mEnv;
    const char *mFuncName;
    ScopedNlSock mSock;
    ScopedNlMsg mMsg;
    bool mOk;
};

struct CapResult {
    uint32_t version = 0;
    uint32_t max_size = 0;
};

static int cap_cb(struct nl_msg *msg, void *arg) {
    auto res = static_cast<CapResult *>(arg);
    struct genlmsghdr *gnlh = static_cast<genlmsghdr *>(nlmsg_data(nlmsg_hdr(msg)));
    struct nlattr *tb[APF_ATTR_INFO_TOTAL_RAM + 1];

    if (nla_parse(tb, APF_ATTR_INFO_TOTAL_RAM, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0),
                  nullptr) < 0) {
        return NL_SKIP;
    }

    if (tb[APF_ATTR_INFO_VERSION]) {
        res->version = nla_get_u32(tb[APF_ATTR_INFO_VERSION]);
    }
    if (tb[APF_ATTR_INFO_TOTAL_RAM]) {
        res->max_size = nla_get_u32(tb[APF_ATTR_INFO_TOTAL_RAM]);
    }
    return NL_OK;
}

static jlong network_stack_utils_getApfCapabilities(JNIEnv *env, jclass clazz, jstring ifname) {
    ApfNetlinkRequest req(env, "getApfCapabilities", ifname, APF_CMD_GET_INFO);
    if (!req) return -1;

    CapResult res;
    if (!req.sendAndRecv(cap_cb, &res)) return -1;

    return (static_cast<jlong>(res.max_size) << 32) | res.version;
}

static void network_stack_utils_installPacketFilter(JNIEnv *env, jclass clazz, jstring ifname,
                                                    jbyteArray program) {
    if (!program) {
        jniThrowErrnoException(env, "installPacketFilter - program", EINVAL);
        return;
    }
    ScopedByteArrayRO prog(env, program);
    if (!prog.get()) return;

    ApfNetlinkRequest req(env, "installPacketFilter", ifname, APF_CMD_WRITE, NLM_F_ACK);
    req.putS32(APF_ATTR_OFFSET, -1).put(APF_ATTR_DATA, prog.get(), prog.size()).sendAndRecv();
}

struct ReadResult {
    JNIEnv *env;
    jbyteArray output;
    bool success = false;
};

static int read_cb(struct nl_msg *msg, void *arg) {
    auto res = static_cast<ReadResult *>(arg);
    struct genlmsghdr *gnlh = static_cast<genlmsghdr *>(nlmsg_data(nlmsg_hdr(msg)));
    struct nlattr *tb[APF_ATTR_DATA + 1];

    if (nla_parse(tb, APF_ATTR_DATA, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), nullptr) <
        0) {
        return NL_SKIP;
    }

    if (tb[APF_ATTR_DATA]) {
        void *data = nla_data(tb[APF_ATTR_DATA]);
        int len = nla_len(tb[APF_ATTR_DATA]);
        int output_len = res->env->GetArrayLength(res->output);
        if (len > output_len) {
            jniThrowExceptionFmt(res->env, "java/io/IOException", "Read buffer too small: %d < %d",
                                 output_len, len);
            return NL_SKIP;
        }
        res->env->SetByteArrayRegion(res->output, 0, len, reinterpret_cast<const jbyte *>(data));
        res->success = true;
    }
    return NL_OK;
}

static jboolean network_stack_utils_readPacketFilterRam(JNIEnv *env, jclass clazz, jstring ifname,
                                                        jbyteArray output) {
    if (!output) {
        jniThrowErrnoException(env, "readPacketFilterRam - output", EINVAL);
        return false;
    }

    ApfNetlinkRequest req(env, "readPacketFilterRam", ifname, APF_CMD_READ);
    ReadResult res = {env, output};
    if (req.putS32(APF_ATTR_OFFSET, 0).putS32(APF_ATTR_DATA_LEN, -1).sendAndRecv(read_cb, &res)) {
        return res.success;
    }
    return false;
}

static void network_stack_utils_setFastPath(JNIEnv *env, jclass clazz, jstring ifname,
                                            jbyteArray ucastMac, jshort vlanTag, jint ucastAddr4,
                                            jboolean enableIpv6Fastpath) {
    if (!ucastMac) {
        jniThrowErrnoException(env, "setFastPath - ucastMac", EINVAL);
        return;
    }

    uint8_t mac[ETH_ALEN];
    if (!checkLenAndCopy(env, ucastMac, ETH_ALEN, mac)) {
        jniThrowException(env, "java/io/IOException", "Invalid ucastMac length");
        return;
    }

    ApfNetlinkRequest req(env, "setFastPath", ifname, APF_CMD_SET_FAST_PATH, NLM_F_ACK);
    req.put(APF_ATTR_FP_UCAST_MAC, mac, sizeof(mac))
        .putS16(APF_ATTR_FP_VLAN_TAG, vlanTag)
        .putU32(APF_ATTR_FP_UCAST_ADDR4, htonl(ucastAddr4))
        .putU8(APF_ATTR_FP_ENABLE_IPV6, enableIpv6Fastpath)
        .sendAndRecv();
}

/*
 * JNI registration.
 */
static const JNINativeMethod gNetworkStackUtilsMethods[] = {
    /* name, signature, funcPtr */
    {"addArpEntry", "([B[BLjava/lang/String;Ljava/io/FileDescriptor;)V",
     (void *)network_stack_utils_addArpEntry},
    {"attachDhcpFilter", "(Ljava/io/FileDescriptor;)V",
     (void *)network_stack_utils_attachDhcpFilter},
    {"attachRaFilter", "(Ljava/io/FileDescriptor;)V", (void *)network_stack_utils_attachRaFilter},
    {"attachEgressMulticastReportFilter", "(Ljava/io/FileDescriptor;)V",
     (void *)network_stack_utils_attachEgressMulticastReportFilter},
    {"attachControlPacketFilter", "(Ljava/io/FileDescriptor;)V",
     (void *)network_stack_utils_attachControlPacketFilter},
    {"getApfCapabilities", "(Ljava/lang/String;)J", (void *)network_stack_utils_getApfCapabilities},
    {"installPacketFilter", "(Ljava/lang/String;[B)V",
     (void *)network_stack_utils_installPacketFilter},
    {"readPacketFilterRam", "(Ljava/lang/String;[B)Z",
     (void *)network_stack_utils_readPacketFilterRam},
    {"setFastPath", "(Ljava/lang/String;[BSIZ)V", (void *)network_stack_utils_setFastPath},
};

extern "C" jint JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, "ERROR: GetEnv failed");
        return JNI_ERR;
    }

    if (jniRegisterNativeMethods(env, NETWORKSTACKUTILS_PKG_NAME, gNetworkStackUtilsMethods,
                                 NELEM(gNetworkStackUtilsMethods)) < 0) {
        return JNI_ERR;
    }

    // generic netlink requires sepolicy changes added in T,
    // but this is entirely useless prior to at least 26Q3 (37 being 26Q2)
    if (android_get_device_api_level() >= 37) {
        ScopedNlSock sock;
        if (!sock) return JNI_ERR;
        if (genl_connect(sock) < 0) {
            // avc: denied { create } for comm="roidJUnitRunner"
            // scontext=u:r:untrusted_app:s0:c128,c256,c512,c768 tcontext=u:r:untrusted_app:s0:c...
            // tclass=netlink_generic_socket app=com.android.server.networkstack.tests
            uid_t u = geteuid();
            if (u == AID_NETWORK_STACK) return JNI_ERR;
            if (u == AID_SYSTEM) return JNI_ERR;
            if (u == AID_ROOT) return JNI_ERR;
            return JNI_VERSION_1_6;
        }
        apf_family_id = genl_ctrl_resolve(sock, APF_FAMILY_NAME);
    }

    return JNI_VERSION_1_6;
}

}  // namespace android
