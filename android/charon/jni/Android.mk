# Vaslid charon helper: strongSwan's libraries (their own Android.mk files)
# and our executable. Built by ../build.sh, which sets VASLID_SWAN (the
# verified strongSwan source) and VASLID_OSSL (static OpenSSL per ABI).
VASLID_JNI := $(call my-dir)

strongswan_CHARON_PLUGINS := android-log socket-default openssl nonce pem \
	x509 pubkey pkcs1 kdf md4 des eap-identity eap-mschapv2 xauth-generic
strongswan_PLUGINS := $(strongswan_CHARON_PLUGINS)

strongswan_PATH := $(VASLID_SWAN)
openssl_PATH := $(VASLID_OSSL)/$(TARGET_ARCH_ABI)/include

include $(strongswan_PATH)/Android.common.mk

# the same flags as strongSwan's Android app (no BYOD/TNC)
strongswan_CFLAGS := \
	-Wall -Wextra -Wno-format -Wno-pointer-sign -Wno-pointer-arith \
	-Wno-sign-compare -Wno-strict-aliasing -Wno-unused-parameter \
	-Wno-missing-field-initializers -Wno-self-assign \
	-DHAVE___BOOL -DHAVE_STDBOOL_H -DHAVE_ALLOCA_H -DHAVE_ALLOCA \
	-DHAVE_CLOCK_GETTIME -DHAVE_DLADDR -DHAVE_PRCTL -DHAVE_LINUX_UDP_H -DHAVE_SIGWAITINFO \
	-DHAVE_STRUCT_SADB_X_POLICY_SADB_X_POLICY_PRIORITY \
	-DHAVE_IPSEC_MODE_BEET -DHAVE_IPSEC_DIR_FWD -DHAVE_IN6ADDR_ANY \
	-DHAVE_IN6_PKTINFO -DHAVE_NETINET_IP6_H -DCONFIG_H_INCLUDED \
	-DMONOLITHIC -DUSE_IKEV1 -DUSE_IKEV2 -DUSE_BUILTIN_PRINTF \
	-DCHARON_UDP_PORT=0 -DCHARON_NATT_PORT=0 \
	-DVERSION=\"$(strongswan_VERSION)\" \
	-DDEV_RANDOM=\"/dev/random\" -DDEV_URANDOM=\"/dev/urandom\"

include $(CLEAR_VARS)
LOCAL_MODULE := libcrypto_static
LOCAL_SRC_FILES := $(VASLID_OSSL)/$(TARGET_ARCH_ABI)/lib/libcrypto.a
LOCAL_EXPORT_C_INCLUDES := $(VASLID_OSSL)/$(TARGET_ARCH_ABI)/include
include $(PREBUILT_STATIC_LIBRARY)

include $(strongswan_PATH)/src/libstrongswan/Android.mk
include $(strongswan_PATH)/src/libipsec/Android.mk
include $(strongswan_PATH)/src/libcharon/Android.mk

include $(CLEAR_VARS)
LOCAL_PATH := $(VASLID_JNI)
LOCAL_MODULE := vaslidcharon
LOCAL_SRC_FILES := vaslid/main.c vaslid/ipc.c vaslid/kernel.c vaslid/service.c \
	$(wildcard $(strongswan_PATH)/src/libcharon/plugins/xauth_generic/*.c)
LOCAL_C_INCLUDES := \
	$(strongswan_PATH)/src/libstrongswan \
	$(strongswan_PATH)/src/libipsec \
	$(strongswan_PATH)/src/libcharon
LOCAL_CFLAGS := $(strongswan_CFLAGS) -DPLUGINS='"$(strongswan_CHARON_PLUGINS)"'
LOCAL_SHARED_LIBRARIES := libstrongswan libipsec libcharon
LOCAL_LDLIBS := -llog
# plugin constructors compiled into the executable (xauth-generic) are
# found with dlsym()
LOCAL_LDFLAGS := -Wl,--export-dynamic
include $(BUILD_EXECUTABLE)
