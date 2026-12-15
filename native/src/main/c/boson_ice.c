/*
 * Copyright (c) 2026 bosonnetwork.io
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#define _POSIX_C_SOURCE 200809L
#include <jni.h>
#include "boson_ice_ffi.h"

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JN(name) Java_io_bosonnetwork_ice_Native_##name
#define PTR(type, handle) ((type *) (uintptr_t) (handle))
#define PACKAGE "io/bosonnetwork/ice/"

_Static_assert(sizeof(jlong) == 8, "JNI long must be 64 bits");
_Static_assert(sizeof(uintptr_t) == sizeof(void *), "Native handle width mismatch");

typedef struct {
    jweak cls;
    jmethodID init;
} cached_ctor;

typedef struct {
    bool initialized;
    /* Bootstrap JDK classes (strong global refs; never pin app class loaders). */
    jclass cls_string;
    jmethodID mid_string_bytes_charset;
    jmethodID mid_string_get_bytes_charset;
    jstring utf8_encoding;
    jclass cls_iae;
    jclass cls_oom;
    jclass cls_ise;

    /* Defining-loader classes (weak global refs so isolated class loaders can unload). */
    jweak cls_native;
    jmethodID mid_socket_address;
    cached_ctor ice_exception;
    cached_ctor ice_credentials;
    cached_ctor candidate;
    cached_ctor selected_turn;
    cached_ctor selected_pair;
    cached_ctor poll_event;
    cached_ctor transmit_info;
    cached_ctor recv_result;
    cached_ctor pending_packet;
} jni_cache;

static jni_cache jni;

static bool cache_global_class(JNIEnv *env, const char *name, jclass *out) {
    jclass local = (*env)->FindClass(env, name);
    if (!local) return false;
    *out = (jclass) (*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    return *out != NULL;
}

static bool cache_weak_ctor(JNIEnv *env, const char *name, const char *signature, cached_ctor *out) {
    jclass local = (*env)->FindClass(env, name);
    if (!local) return false;
    jmethodID init = (*env)->GetMethodID(env, local, "<init>", signature);
    jweak weak = init ? (*env)->NewWeakGlobalRef(env, local) : NULL;
    (*env)->DeleteLocalRef(env, local);
    if (!weak) return false;
    out->cls = weak;
    out->init = init;
    return true;
}

static void free_global_ref(JNIEnv *env, jobject *ref) {
    if (*ref) { (*env)->DeleteGlobalRef(env, *ref); *ref = NULL; }
}

static void free_weak_ref(JNIEnv *env, jweak *ref) {
    if (*ref) { (*env)->DeleteWeakGlobalRef(env, *ref); *ref = NULL; }
}

static void jni_cache_free(JNIEnv *env) {
    free_global_ref(env, (jobject *) &jni.cls_string);
    free_global_ref(env, (jobject *) &jni.utf8_encoding);
    free_global_ref(env, (jobject *) &jni.cls_iae);
    free_global_ref(env, (jobject *) &jni.cls_oom);
    free_global_ref(env, (jobject *) &jni.cls_ise);

    free_weak_ref(env, &jni.cls_native);
    free_weak_ref(env, &jni.ice_exception.cls);
    free_weak_ref(env, &jni.ice_credentials.cls);
    free_weak_ref(env, &jni.candidate.cls);
    free_weak_ref(env, &jni.selected_turn.cls);
    free_weak_ref(env, &jni.selected_pair.cls);
    free_weak_ref(env, &jni.poll_event.cls);
    free_weak_ref(env, &jni.transmit_info.cls);
    free_weak_ref(env, &jni.recv_result.cls);
    free_weak_ref(env, &jni.pending_packet.cls);
    memset(&jni, 0, sizeof(jni));
}

static bool jni_cache_init(JNIEnv *env) {
    memset(&jni, 0, sizeof(jni));
    if (!cache_global_class(env, "java/lang/String", &jni.cls_string)) goto fail;
    jni.mid_string_bytes_charset = (*env)->GetMethodID(env, jni.cls_string, "<init>", "([BLjava/lang/String;)V");
    if (!jni.mid_string_bytes_charset) goto fail;
    jni.mid_string_get_bytes_charset = (*env)->GetMethodID(env, jni.cls_string, "getBytes", "(Ljava/lang/String;)[B");
    if (!jni.mid_string_get_bytes_charset) goto fail;

    jstring utf8 = (*env)->NewStringUTF(env, "UTF-8");
    if (!utf8) goto fail;
    jni.utf8_encoding = (jstring) (*env)->NewGlobalRef(env, utf8);
    (*env)->DeleteLocalRef(env, utf8);
    if (!jni.utf8_encoding) goto fail;

    if (!cache_global_class(env, "java/lang/IllegalArgumentException", &jni.cls_iae)) goto fail;
    if (!cache_global_class(env, "java/lang/OutOfMemoryError", &jni.cls_oom)) goto fail;
    if (!cache_global_class(env, "java/lang/IllegalStateException", &jni.cls_ise)) goto fail;

    jclass native_cls = (*env)->FindClass(env, PACKAGE "Native");
    if (!native_cls) goto fail;
    jni.mid_socket_address = (*env)->GetStaticMethodID(env, native_cls, "socketAddress",
                                                       "([BII)Ljava/net/InetSocketAddress;");
    jni.cls_native = jni.mid_socket_address ? (*env)->NewWeakGlobalRef(env, native_cls) : NULL;
    (*env)->DeleteLocalRef(env, native_cls);
    if (!jni.cls_native) goto fail;

    bool ok = cache_weak_ctor(env, PACKAGE "IceException", "(II)V", &jni.ice_exception)
        && cache_weak_ctor(env, PACKAGE "IceCredentials",
                           "(Ljava/lang/String;Ljava/lang/String;)V", &jni.ice_credentials)
        && cache_weak_ctor(env, PACKAGE "Candidate",
                           "(IIIIJLjava/net/InetSocketAddress;Ljava/net/InetSocketAddress;"
                           "Ljava/net/InetSocketAddress;Ljava/lang/String;)V",
                           &jni.candidate)
        && cache_weak_ctor(env, PACKAGE "SelectedTurn",
                           "(ILjava/net/InetSocketAddress;Ljava/net/InetSocketAddress;)V",
                           &jni.selected_turn)
        && cache_weak_ctor(env, PACKAGE "SelectedPair",
                           "(L" PACKAGE "Candidate;L" PACKAGE "Candidate;L" PACKAGE "SelectedTurn;)V",
                           &jni.selected_pair)
        && cache_weak_ctor(env, PACKAGE "PollEvent",
                           "(IIIIIJLjava/net/InetSocketAddress;Ljava/net/InetSocketAddress;"
                           "L" PACKAGE "Candidate;L" PACKAGE "Candidate;L" PACKAGE "SelectedTurn;)V",
                           &jni.poll_event)
        && cache_weak_ctor(env, PACKAGE "TransmitInfo",
                           "(IILjava/net/InetSocketAddress;Ljava/net/InetSocketAddress;I)V",
                           &jni.transmit_info)
        && cache_weak_ctor(env, PACKAGE "RecvResult", "(ZZI)V", &jni.recv_result)
        && cache_weak_ctor(env, PACKAGE "PendingPacket", "(II)V", &jni.pending_packet);

    if (!ok) goto fail;
    jni.initialized = true;
    return true;

fail:
    jni_cache_free(env);
    return false;
}

static void throw_class_or_find(JNIEnv *env, jclass cached, const char *name, const char *msg) {
    if ((*env)->ExceptionCheck(env)) return;
    if (cached) {
        (*env)->ThrowNew(env, cached, msg);
        return;
    }
    jclass local = (*env)->FindClass(env, name);
    if (local) {
        (*env)->ThrowNew(env, local, msg);
        (*env)->DeleteLocalRef(env, local);
    }
}

static jclass lock_weak_class(JNIEnv *env, jweak weak) {
    if (!weak) {
        throw_class_or_find(env, jni.cls_ise, "java/lang/IllegalStateException",
                            "BosonIce JNI cache is not initialized");
        return NULL;
    }
    jclass cls = (jclass) (*env)->NewLocalRef(env, weak);
    if (!cls)
        throw_class_or_find(env, jni.cls_ise, "java/lang/IllegalStateException",
                            "BosonIce class loader was unloaded");
    return cls;
}

static void throw_iae(JNIEnv *env, const char *msg) {
    throw_class_or_find(env, jni.cls_iae, "java/lang/IllegalArgumentException", msg);
}

static void throw_oom(JNIEnv *env, const char *msg) {
    throw_class_or_find(env, jni.cls_oom, "java/lang/OutOfMemoryError", msg);
}

static void throw_ice(JNIEnv *env, int32_t code, jint required_capacity) {
    if ((*env)->ExceptionCheck(env)) return;
    jclass cls = lock_weak_class(env, jni.ice_exception.cls);
    if (!cls) return;
    jobject ex = (*env)->NewObject(env, cls, jni.ice_exception.init, (jint) code, required_capacity);
    (*env)->DeleteLocalRef(env, cls);
    if (ex) {
        (*env)->Throw(env, (jthrowable) ex);
        (*env)->DeleteLocalRef(env, ex);
    }
}

static jstring new_utf8_string(JNIEnv *env, const uint8_t *bytes, size_t len) {
    if (len > (size_t) INT_MAX) {
        throw_iae(env, "String exceeds maximum JNI length");
        return NULL;
    }
    jbyteArray arr = (*env)->NewByteArray(env, (jsize) len);
    if (!arr) return NULL;
    if (len > 0)
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize) len, (const jbyte *) bytes);
    jstring str = (jstring) (*env)->NewObject(env, jni.cls_string, jni.mid_string_bytes_charset,
                                              arr, jni.utf8_encoding);
    (*env)->DeleteLocalRef(env, arr);
    return str;
}

/* Allocates a malloc'd UTF-8 copy of a Java String. Caller must free(*out). */
static bool copy_utf8_string(JNIEnv *env, jstring str, uint8_t **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (!str) {
        throw_iae(env, "String must not be null");
        return false;
    }
    jbyteArray arr = (jbyteArray) (*env)->CallObjectMethod(env, str, jni.mid_string_get_bytes_charset,
                                                           jni.utf8_encoding);
    if ((*env)->ExceptionCheck(env) || !arr) return false;
    jsize len = (*env)->GetArrayLength(env, arr);
    if (len < 0) {
        (*env)->DeleteLocalRef(env, arr);
        throw_iae(env, "Invalid string byte length");
        return false;
    }
    if (len == 0) {
        (*env)->DeleteLocalRef(env, arr);
        return true;
    }
    uint8_t *buf = (uint8_t *) malloc((size_t) len);
    if (!buf) {
        (*env)->DeleteLocalRef(env, arr);
        throw_oom(env, "Out of native memory");
        return false;
    }
    (*env)->GetByteArrayRegion(env, arr, 0, len, (jbyte *) buf);
    (*env)->DeleteLocalRef(env, arr);
    if ((*env)->ExceptionCheck(env)) {
        free(buf);
        return false;
    }
    *out = buf;
    *out_len = (size_t) len;
    return true;
}

static bool to_c_addr(JNIEnv *env, jbyteArray ip, jint port, jint scope_id, BosonIceAddr *out) {
    memset(out, 0, sizeof(*out));
    if (!ip) {
        throw_iae(env, "Address bytes must not be null");
        return false;
    }
    if (port < 0 || port > 65535) {
        throw_iae(env, "Port must be between 0 and 65535");
        return false;
    }
    jsize len = (*env)->GetArrayLength(env, ip);
    if (len != 4 && len != 16) {
        throw_iae(env, "Address must be 4 (IPv4) or 16 (IPv6) bytes");
        return false;
    }
    (*env)->GetByteArrayRegion(env, ip, 0, len, (jbyte *) out->addr);
    if ((*env)->ExceptionCheck(env)) return false;
    out->family = (len == 4) ? 4 : 6;
    out->port = (uint16_t) port;
    out->scope_id = (len == 16 && scope_id > 0) ? (uint32_t) scope_id : 0u;
    return true;
}

static jobject from_c_addr(JNIEnv *env, const BosonIceAddr *addr) {
    if (!addr || (addr->family != 4 && addr->family != 6)) return NULL;
    jsize len = (addr->family == 4) ? 4 : 16;
    jbyteArray ip = (*env)->NewByteArray(env, len);
    if (!ip) return NULL;
    (*env)->SetByteArrayRegion(env, ip, 0, len, (const jbyte *) addr->addr);
    jclass native_cls = lock_weak_class(env, jni.cls_native);
    if (!native_cls) {
        (*env)->DeleteLocalRef(env, ip);
        return NULL;
    }
    jobject sa = (*env)->CallStaticObjectMethod(env, native_cls, jni.mid_socket_address,
                                                ip, (jint) addr->port, (jint) addr->scope_id);
    (*env)->DeleteLocalRef(env, native_cls);
    (*env)->DeleteLocalRef(env, ip);
    return sa;
}

static jobject from_c_candidate(JNIEnv *env, const BosonIceCandidate *cand) {
    jobject address = from_c_addr(env, &cand->address);
    if ((*env)->ExceptionCheck(env) || !address) return NULL;

    jobject base = NULL;
    if (cand->has_base_address) {
        base = from_c_addr(env, &cand->base_address);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->DeleteLocalRef(env, address);
            return NULL;
        }
    }

    jobject related = NULL;
    if (cand->has_related_address) {
        related = from_c_addr(env, &cand->related_address);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->DeleteLocalRef(env, address);
            if (base) (*env)->DeleteLocalRef(env, base);
            return NULL;
        }
    }

    jstring foundation = new_utf8_string(env, cand->foundation, cand->foundation_len);
    if (!foundation) {
        (*env)->DeleteLocalRef(env, address);
        if (base) (*env)->DeleteLocalRef(env, base);
        if (related) (*env)->DeleteLocalRef(env, related);
        return NULL;
    }

    jclass cls = lock_weak_class(env, jni.candidate.cls);
    if (!cls) {
        (*env)->DeleteLocalRef(env, address);
        if (base) (*env)->DeleteLocalRef(env, base);
        if (related) (*env)->DeleteLocalRef(env, related);
        (*env)->DeleteLocalRef(env, foundation);
        return NULL;
    }

    jobject obj = (*env)->NewObject(env, cls, jni.candidate.init,
                                    (jint) cand->component_id,
                                    (jint) cand->candidate_type,
                                    (jint) cand->transport,
                                    (jint) cand->tcp_type,
                                    (jlong) (uint64_t) cand->priority,
                                    address, base, related, foundation);
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, address);
    if (base) (*env)->DeleteLocalRef(env, base);
    if (related) (*env)->DeleteLocalRef(env, related);
    (*env)->DeleteLocalRef(env, foundation);
    return obj;
}

static bool to_c_candidate(JNIEnv *env, jint component_id, jint candidate_type, jint transport,
                           jint tcp_type, jlong priority,
                           jbyteArray addr, jint port, jint scope_id,
                           jbyteArray base_addr, jint base_port, jint base_scope_id,
                           jbyteArray related_addr, jint related_port, jint related_scope_id,
                           jstring foundation, BosonIceCandidate *out) {
    memset(out, 0, sizeof(*out));
    if (component_id <= 0 || priority < 0 || priority > 0xFFFFFFFFLL) {
        throw_iae(env, "Invalid candidate componentId or priority");
        return false;
    }
    if (candidate_type < 0 || candidate_type > 3 || transport < 0 || transport > 1
            || tcp_type < -1 || tcp_type > 2) {
        throw_iae(env, "Invalid candidate type, transport, or tcpType");
        return false;
    }
    if (!to_c_addr(env, addr, port, scope_id, &out->address)) return false;
    if (base_addr) {
        if (!to_c_addr(env, base_addr, base_port, base_scope_id, &out->base_address)) return false;
        out->has_base_address = 1;
    }
    if (related_addr) {
        if (!to_c_addr(env, related_addr, related_port, related_scope_id, &out->related_address)) return false;
        out->has_related_address = 1;
    }
    uint8_t *fbytes = NULL;
    size_t flen = 0;
    if (!copy_utf8_string(env, foundation, &fbytes, &flen)) return false;
    if (flen == 0 || flen > 32) {
        free(fbytes);
        throw_iae(env, "Candidate foundation length must be 1..32 ASCII ICE characters");
        return false;
    }
    for (size_t i = 0; i < flen; i++) {
        uint8_t c = fbytes[i];
        bool ok_char = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok_char) {
            free(fbytes);
            throw_iae(env, "Candidate foundation contains invalid character");
            return false;
        }
    }
    memcpy(out->foundation, fbytes, flen);
    free(fbytes);

    out->component_id = (uint32_t) component_id;
    out->candidate_type = (uint8_t) candidate_type;
    out->transport = (uint8_t) transport;
    out->tcp_type = (int8_t) tcp_type;
    out->priority = (uint32_t) priority;
    out->foundation_len = (uint32_t) flen;
    return true;
}

static jobject from_c_selected_turn(JNIEnv *env, const BosonIceSelectedTurn *turn) {
    jobject local = from_c_addr(env, &turn->local_address);
    if ((*env)->ExceptionCheck(env) || !local) return NULL;
    jobject remote = from_c_addr(env, &turn->remote_address);
    if ((*env)->ExceptionCheck(env) || !remote) {
        (*env)->DeleteLocalRef(env, local);
        return NULL;
    }
    jclass cls = lock_weak_class(env, jni.selected_turn.cls);
    if (!cls) {
        (*env)->DeleteLocalRef(env, local);
        (*env)->DeleteLocalRef(env, remote);
        return NULL;
    }
    jobject obj = (*env)->NewObject(env, cls, jni.selected_turn.init,
                                    (jint) turn->transport, local, remote);
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, local);
    (*env)->DeleteLocalRef(env, remote);
    return obj;
}

static jobject from_c_transmit_info(JNIEnv *env, const BosonIceTransmitInfo *info) {
    jobject from = from_c_addr(env, &info->from);
    if ((*env)->ExceptionCheck(env) || !from) return NULL;
    jobject to = from_c_addr(env, &info->to);
    if ((*env)->ExceptionCheck(env) || !to) {
        (*env)->DeleteLocalRef(env, from);
        return NULL;
    }
    jclass cls = lock_weak_class(env, jni.transmit_info.cls);
    if (!cls) {
        (*env)->DeleteLocalRef(env, from);
        (*env)->DeleteLocalRef(env, to);
        return NULL;
    }
    jobject obj = (*env)->NewObject(env, cls, jni.transmit_info.init,
                                    (jint) info->stream_id, (jint) info->transport,
                                    from, to, (jint) info->len);
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, from);
    (*env)->DeleteLocalRef(env, to);
    return obj;
}

static bool direct_slice(JNIEnv *env, jobject buffer, jint pos, jint len,
                         bool allow_null_empty, uint8_t **ptr_out, size_t *len_out) {
    *ptr_out = NULL;
    *len_out = 0;
    if (pos < 0 || len < 0) {
        throw_iae(env, "Buffer position and length must be nonnegative");
        return false;
    }
    if (!buffer) {
        if (allow_null_empty && pos == 0 && len == 0) return true;
        throw_iae(env, "Direct ByteBuffer must not be null");
        return false;
    }
    jlong cap = (*env)->GetDirectBufferCapacity(env, buffer);
    if (cap < 0) {
        throw_iae(env, "ByteBuffer must be direct");
        return false;
    }
    if ((uint64_t) pos + (uint64_t) len > (uint64_t) cap) {
        throw_iae(env, "ByteBuffer slice exceeds capacity");
        return false;
    }
    if (len == 0) {
        *ptr_out = NULL;
        *len_out = 0;
        return true;
    }
    void *base = (*env)->GetDirectBufferAddress(env, buffer);
    if (!base) {
        throw_iae(env, "ByteBuffer must be direct");
        return false;
    }
    *ptr_out = ((uint8_t *) base) + pos;
    *len_out = (size_t) len;
    return true;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) vm;
    (void) reserved;
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void) reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) == JNI_OK && env)
        jni_cache_free(env);
}

JNIEXPORT jint JNICALL JN(bindingAbi)(JNIEnv *env, jclass type) {
    (void) env;
    (void) type;
    return BOSON_BINDING_ABI;
}

JNIEXPORT jstring JNICALL JN(bindingVersion)(JNIEnv *env, jclass type) {
    (void) type;
    return (*env)->NewStringUTF(env, BOSON_BINDING_VERSION);
}

JNIEXPORT jstring JNICALL JN(version)(JNIEnv *env, jclass type) {
    (void) type;
    return (*env)->NewStringUTF(env, boson_ice_version());
}

JNIEXPORT jboolean JNICALL JN(init)(JNIEnv *env, jclass type) {
    (void) type;
    if (jni.initialized) return JNI_TRUE;
    return jni_cache_init(env) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL JN(free)(JNIEnv *env, jclass type, jlong handle) {
    (void) env;
    (void) type;
    if (handle != 0)
        boson_ice_agent_free(PTR(BosonIceAgent, handle));
}

JNIEXPORT jstring JNICALL JN(randomString)(JNIEnv *env, jclass type, jint length) {
    (void) type;
    if (length < 0 || length > 4096) {
        throw_iae(env, "length must be between 0 and 4096");
        return NULL;
    }
    if (length == 0)
        return new_utf8_string(env, (const uint8_t *) "", 0);
    uint8_t *buf = (uint8_t *) malloc((size_t) length);
    if (!buf) {
        throw_oom(env, "Out of native memory");
        return NULL;
    }
    int32_t rc = boson_ice_random_string((size_t) length, buf, (size_t) length);
    if (rc < 0) {
        free(buf);
        throw_ice(env, rc, 0);
        return NULL;
    }
    jstring res = new_utf8_string(env, buf, (size_t) rc);
    free(buf);
    return res;
}

JNIEXPORT jobject JNICALL JN(candidateParseSdp)(JNIEnv *env, jclass type, jstring sdp) {
    (void) type;
    uint8_t *bytes = NULL;
    size_t len = 0;
    if (!copy_utf8_string(env, sdp, &bytes, &len)) return NULL;
    BosonIceCandidate cand;
    int32_t rc = boson_ice_candidate_parse_sdp(bytes, len, &cand);
    free(bytes);
    if (rc < 0) {
        throw_ice(env, rc, 0);
        return NULL;
    }
    return from_c_candidate(env, &cand);
}

JNIEXPORT jstring JNICALL JN(candidateToSdp)(JNIEnv *env, jclass type,
                                             jint component_id, jint candidate_type,
                                             jint transport, jint tcp_type, jlong priority,
                                             jbyteArray addr, jint port, jint scope_id,
                                             jbyteArray base_addr, jint base_port, jint base_scope_id,
                                             jbyteArray related_addr, jint related_port, jint related_scope_id,
                                             jstring foundation) {
    (void) type;
    BosonIceCandidate cand;
    if (!to_c_candidate(env, component_id, candidate_type, transport, tcp_type, priority,
                        addr, port, scope_id, base_addr, base_port, base_scope_id,
                        related_addr, related_port, related_scope_id, foundation, &cand))
        return NULL;

    uint8_t stack_buf[512];
    size_t len = sizeof(stack_buf);
    int32_t rc = boson_ice_candidate_to_sdp(&cand, stack_buf, &len);
    if (rc == BOSON_ICE_OK)
        return new_utf8_string(env, stack_buf, len);
    if (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT) {
        uint8_t *heap = (uint8_t *) malloc(len);
        if (!heap) {
            throw_oom(env, "Out of native memory");
            return NULL;
        }
        size_t cap = len;
        rc = boson_ice_candidate_to_sdp(&cand, heap, &cap);
        jstring out = (rc == BOSON_ICE_OK) ? new_utf8_string(env, heap, cap) : NULL;
        free(heap);
        if (rc < 0) throw_ice(env, rc, 0);
        return out;
    }
    throw_ice(env, rc, 0);
    return NULL;
}

JNIEXPORT jlong JNICALL JN(agentNew)(JNIEnv *env, jclass type,
                                     jboolean controlling, jboolean trickle_ice,
                                     jboolean has_timing_advance, jlong timing_advance_nanos,
                                     jboolean has_retransmits, jlong rto_initial_nanos,
                                     jlong rto_max_nanos, jint rto_retransmits,
                                     jlong rto_final_timeout_nanos) {
    (void) type;
    if (has_timing_advance && timing_advance_nanos < 0) {
        throw_iae(env, "timingAdvanceNanos must be nonnegative");
        return 0;
    }
    if (has_retransmits && (rto_initial_nanos < 0 || rto_max_nanos < 0
            || rto_retransmits < 0 || rto_final_timeout_nanos < 0)) {
        throw_iae(env, "retransmit parameters must be nonnegative");
        return 0;
    }
    BosonIceConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.controlling = controlling ? 1 : 0;
    cfg.trickle_ice = trickle_ice ? 1 : 0;
    cfg.has_timing_advance = has_timing_advance ? 1 : 0;
    cfg.has_retransmits = has_retransmits ? 1 : 0;
    cfg.timing_advance_nanos = timing_advance_nanos;
    cfg.rto_initial_nanos = rto_initial_nanos;
    cfg.rto_max_nanos = rto_max_nanos;
    cfg.rto_retransmits = (uint32_t) rto_retransmits;
    cfg.rto_final_timeout_nanos = rto_final_timeout_nanos;

    BosonIceAgent *agent = boson_ice_agent_new(&cfg);
    return (jlong) (uintptr_t) agent;
}

JNIEXPORT jboolean JNICALL JN(agentControlling)(JNIEnv *env, jclass type, jlong handle) {
    (void) env;
    (void) type;
    return boson_ice_agent_controlling(PTR(BosonIceAgent, handle)) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL JN(agentTimingAdvanceNanos)(JNIEnv *env, jclass type, jlong handle) {
    (void) env;
    (void) type;
    return (jlong) boson_ice_agent_timing_advance_nanos(PTR(BosonIceAgent, handle));
}

JNIEXPORT jint JNICALL JN(agentSetTimingAdvanceNanos)(JNIEnv *env, jclass type, jlong handle, jlong nanos) {
    (void) env;
    (void) type;
    return (jint) boson_ice_agent_set_timing_advance_nanos(PTR(BosonIceAgent, handle), nanos);
}

JNIEXPORT jint JNICALL JN(agentSetRequestRetransmits)(JNIEnv *env, jclass type, jlong handle,
                                                      jlong initial_nanos, jlong max_nanos,
                                                      jint retransmits, jlong final_timeout_nanos) {
    (void) type;
    if (retransmits < 0) {
        throw_iae(env, "retransmits must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    return (jint) boson_ice_agent_set_request_retransmits(PTR(BosonIceAgent, handle),
                                                          initial_nanos, max_nanos,
                                                          (uint32_t) retransmits,
                                                          final_timeout_nanos);
}

JNIEXPORT jint JNICALL JN(agentAddStream)(JNIEnv *env, jclass type, jlong handle) {
    (void) env;
    (void) type;
    return (jint) boson_ice_agent_add_stream(PTR(BosonIceAgent, handle));
}

JNIEXPORT jint JNICALL JN(agentAddComponent)(JNIEnv *env, jclass type, jlong handle, jint stream_id) {
    (void) type;
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    return (jint) boson_ice_agent_add_component(PTR(BosonIceAgent, handle), (uint32_t) stream_id);
}

static jint set_creds_jni(JNIEnv *env, jlong handle, jint stream_id, jstring ufrag, jstring password, bool local) {
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    uint8_t *ub = NULL, *pb = NULL;
    size_t ulen = 0, plen = 0;
    if (!copy_utf8_string(env, ufrag, &ub, &ulen)) return BOSON_ICE_ERR_INVALID_ARGUMENT;
    if (!copy_utf8_string(env, password, &pb, &plen)) {
        free(ub);
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    int32_t rc = local
        ? boson_ice_stream_set_local_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                 ub, ulen, pb, plen)
        : boson_ice_stream_set_remote_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                  ub, ulen, pb, plen);
    free(ub);
    free(pb);
    return (jint) rc;
}

static jobject get_creds_jni(JNIEnv *env, jlong handle, jint stream_id, bool local) {
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return NULL;
    }
    uint8_t u_stack[128];
    uint8_t p_stack[128];
    size_t ulen = sizeof(u_stack);
    size_t plen = sizeof(p_stack);
    int32_t rc = local
        ? boson_ice_stream_get_local_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                 u_stack, &ulen, p_stack, &plen)
        : boson_ice_stream_get_remote_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                  u_stack, &ulen, p_stack, &plen);
    if (rc == 0) return NULL;

    uint8_t *ub = u_stack;
    uint8_t *pb = p_stack;
    bool heap = false;
    if (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT) {
        ub = (uint8_t *) malloc(ulen > 0 ? ulen : 1);
        pb = (uint8_t *) malloc(plen > 0 ? plen : 1);
        if (!ub || !pb) {
            free(ub);
            free(pb);
            throw_oom(env, "Out of native memory");
            return NULL;
        }
        heap = true;
        rc = local
            ? boson_ice_stream_get_local_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                     ub, &ulen, pb, &plen)
            : boson_ice_stream_get_remote_credentials(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                                      ub, &ulen, pb, &plen);
    }
    if (rc < 0) {
        if (heap) { free(ub); free(pb); }
        throw_ice(env, rc, 0);
        return NULL;
    }
    jstring js_ufrag = new_utf8_string(env, ub, ulen);
    jstring js_passwd = js_ufrag ? new_utf8_string(env, pb, plen) : NULL;
    if (heap) { free(ub); free(pb); }
    if (!js_ufrag || !js_passwd) {
        if (js_ufrag) (*env)->DeleteLocalRef(env, js_ufrag);
        return NULL;
    }
    jclass cls = lock_weak_class(env, jni.ice_credentials.cls);
    if (!cls) {
        (*env)->DeleteLocalRef(env, js_ufrag);
        (*env)->DeleteLocalRef(env, js_passwd);
        return NULL;
    }
    jobject obj = (*env)->NewObject(env, cls, jni.ice_credentials.init, js_ufrag, js_passwd);
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, js_ufrag);
    (*env)->DeleteLocalRef(env, js_passwd);
    return obj;
}

JNIEXPORT jint JNICALL JN(streamSetLocalCredentials)(JNIEnv *env, jclass type, jlong handle,
                                                     jint stream_id, jstring ufrag, jstring password) {
    (void) type;
    return set_creds_jni(env, handle, stream_id, ufrag, password, true);
}

JNIEXPORT jobject JNICALL JN(streamGetLocalCredentials)(JNIEnv *env, jclass type, jlong handle, jint stream_id) {
    (void) type;
    return get_creds_jni(env, handle, stream_id, true);
}

JNIEXPORT jint JNICALL JN(streamSetRemoteCredentials)(JNIEnv *env, jclass type, jlong handle,
                                                      jint stream_id, jstring ufrag, jstring password) {
    (void) type;
    return set_creds_jni(env, handle, stream_id, ufrag, password, false);
}

JNIEXPORT jobject JNICALL JN(streamGetRemoteCredentials)(JNIEnv *env, jclass type, jlong handle, jint stream_id) {
    (void) type;
    return get_creds_jni(env, handle, stream_id, false);
}

static bool unpack_sockets(JNIEnv *env, jintArray transports, jobjectArray addrs,
                           jintArray ports, jintArray scopes,
                           BosonIceSocket **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (!transports || !addrs || !ports || !scopes) {
        throw_iae(env, "Socket arrays must not be null");
        return false;
    }
    jsize n = (*env)->GetArrayLength(env, transports);
    if (n != (*env)->GetArrayLength(env, addrs)
            || n != (*env)->GetArrayLength(env, ports)
            || n != (*env)->GetArrayLength(env, scopes)) {
        throw_iae(env, "Socket array length mismatch");
        return false;
    }
    if (n == 0) return true;

    BosonIceSocket *arr = (BosonIceSocket *) calloc((size_t) n, sizeof(BosonIceSocket));
    jint *t_vals = (jint *) malloc((size_t) n * sizeof(jint));
    jint *p_vals = (jint *) malloc((size_t) n * sizeof(jint));
    jint *s_vals = (jint *) malloc((size_t) n * sizeof(jint));
    if (!arr || !t_vals || !p_vals || !s_vals) {
        free(arr); free(t_vals); free(p_vals); free(s_vals);
        throw_oom(env, "Out of native memory");
        return false;
    }
    bool ok = true;
    (*env)->GetIntArrayRegion(env, transports, 0, n, t_vals);
    if ((*env)->ExceptionCheck(env)) ok = false;
    if (ok) {
        (*env)->GetIntArrayRegion(env, ports, 0, n, p_vals);
        if ((*env)->ExceptionCheck(env)) ok = false;
    }
    if (ok) {
        (*env)->GetIntArrayRegion(env, scopes, 0, n, s_vals);
        if ((*env)->ExceptionCheck(env)) ok = false;
    }
    for (jsize i = 0; ok && i < n; i++) {
        if (t_vals[i] < 0 || t_vals[i] > 1) {
            throw_iae(env, "Invalid transport value");
            ok = false;
            break;
        }
        jbyteArray ip = (jbyteArray) (*env)->GetObjectArrayElement(env, addrs, i);
        if ((*env)->ExceptionCheck(env)) {
            if (ip) (*env)->DeleteLocalRef(env, ip);
            ok = false;
            break;
        }
        arr[i].transport = (uint8_t) t_vals[i];
        ok = to_c_addr(env, ip, p_vals[i], s_vals[i], &arr[i].address);
        if (ip) (*env)->DeleteLocalRef(env, ip);
    }
    free(t_vals); free(p_vals); free(s_vals);
    if (!ok) {
        free(arr);
        return false;
    }
    *out = arr;
    *out_len = (size_t) n;
    return true;
}

JNIEXPORT jint JNICALL JN(componentGatherCandidates)(
        JNIEnv *env, jclass type, jlong handle, jint stream_id, jint component_id,
        jintArray socket_transports, jobjectArray socket_addrs, jintArray socket_ports, jintArray socket_scopes,
        jintArray stun_transports, jobjectArray stun_addrs, jintArray stun_ports, jintArray stun_scopes,
        jintArray turn_client_transports, jintArray turn_alloc_transports,
        jbooleanArray turn_ipv4, jbooleanArray turn_ipv6,
        jobjectArray turn_local_addrs, jintArray turn_local_ports, jintArray turn_local_scopes,
        jobjectArray turn_server_addrs, jintArray turn_server_ports, jintArray turn_server_scopes,
        jobjectArray turn_usernames, jobjectArray turn_passwords) {
    (void) type;
    if (stream_id < 0 || component_id <= 0) {
        throw_iae(env, "Invalid streamId or componentId");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }

    BosonIceSocket *c_sockets = NULL;
    size_t c_sockets_len = 0;
    if (!unpack_sockets(env, socket_transports, socket_addrs, socket_ports, socket_scopes,
                        &c_sockets, &c_sockets_len))
        return BOSON_ICE_ERR_INVALID_ARGUMENT;

    BosonIceSocket *c_stuns = NULL;
    size_t c_stuns_len = 0;
    if (!unpack_sockets(env, stun_transports, stun_addrs, stun_ports, stun_scopes,
                        &c_stuns, &c_stuns_len)) {
        free(c_sockets);
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }

    if (!turn_client_transports || !turn_alloc_transports || !turn_ipv4 || !turn_ipv6
            || !turn_local_addrs || !turn_local_ports || !turn_local_scopes
            || !turn_server_addrs || !turn_server_ports || !turn_server_scopes
            || !turn_usernames || !turn_passwords) {
        free(c_sockets); free(c_stuns);
        throw_iae(env, "TURN server arrays must not be null");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }

    jsize tn = (*env)->GetArrayLength(env, turn_client_transports);
    if (tn != (*env)->GetArrayLength(env, turn_alloc_transports)
            || tn != (*env)->GetArrayLength(env, turn_ipv4)
            || tn != (*env)->GetArrayLength(env, turn_ipv6)
            || tn != (*env)->GetArrayLength(env, turn_local_addrs)
            || tn != (*env)->GetArrayLength(env, turn_local_ports)
            || tn != (*env)->GetArrayLength(env, turn_local_scopes)
            || tn != (*env)->GetArrayLength(env, turn_server_addrs)
            || tn != (*env)->GetArrayLength(env, turn_server_ports)
            || tn != (*env)->GetArrayLength(env, turn_server_scopes)
            || tn != (*env)->GetArrayLength(env, turn_usernames)
            || tn != (*env)->GetArrayLength(env, turn_passwords)) {
        free(c_sockets); free(c_stuns);
        throw_iae(env, "TURN server array length mismatch");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }

    BosonIceTurnServer *c_turns = NULL;
    uint8_t **owned_users = NULL;
    uint8_t **owned_passes = NULL;
    bool ok = true;

    if (tn > 0) {
        c_turns = (BosonIceTurnServer *) calloc((size_t) tn, sizeof(BosonIceTurnServer));
        owned_users = (uint8_t **) calloc((size_t) tn, sizeof(uint8_t *));
        owned_passes = (uint8_t **) calloc((size_t) tn, sizeof(uint8_t *));
        jint *ct_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        jint *at_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        jboolean *v4_vals = (jboolean *) malloc((size_t) tn * sizeof(jboolean));
        jboolean *v6_vals = (jboolean *) malloc((size_t) tn * sizeof(jboolean));
        jint *lp_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        jint *ls_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        jint *sp_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        jint *ss_vals = (jint *) malloc((size_t) tn * sizeof(jint));
        if (!c_turns || !owned_users || !owned_passes || !ct_vals || !at_vals
                || !v4_vals || !v6_vals || !lp_vals || !ls_vals || !sp_vals || !ss_vals) {
            free(ct_vals); free(at_vals); free(v4_vals); free(v6_vals);
            free(lp_vals); free(ls_vals); free(sp_vals); free(ss_vals);
            free(c_turns); free(owned_users); free(owned_passes);
            free(c_sockets); free(c_stuns);
            throw_oom(env, "Out of native memory");
            return BOSON_ICE_ERR_FAILED;
        }
        (*env)->GetIntArrayRegion(env, turn_client_transports, 0, tn, ct_vals);
        if ((*env)->ExceptionCheck(env)) ok = false;
        if (ok) {
            (*env)->GetIntArrayRegion(env, turn_alloc_transports, 0, tn, at_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetBooleanArrayRegion(env, turn_ipv4, 0, tn, v4_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetBooleanArrayRegion(env, turn_ipv6, 0, tn, v6_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetIntArrayRegion(env, turn_local_ports, 0, tn, lp_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetIntArrayRegion(env, turn_local_scopes, 0, tn, ls_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetIntArrayRegion(env, turn_server_ports, 0, tn, sp_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }
        if (ok) {
            (*env)->GetIntArrayRegion(env, turn_server_scopes, 0, tn, ss_vals);
            if ((*env)->ExceptionCheck(env)) ok = false;
        }

        for (jsize i = 0; ok && i < tn; i++) {
            if (ct_vals[i] < 0 || ct_vals[i] > 1 || at_vals[i] < 0 || at_vals[i] > 1) {
                throw_iae(env, "Invalid TURN transport value");
                ok = false;
                break;
            }
            jbyteArray lip = NULL;
            jbyteArray sip = NULL;
            jstring user = NULL;
            jstring pass = NULL;

            lip = (jbyteArray) (*env)->GetObjectArrayElement(env, turn_local_addrs, i);
            if ((*env)->ExceptionCheck(env)) ok = false;
            if (ok) {
                sip = (jbyteArray) (*env)->GetObjectArrayElement(env, turn_server_addrs, i);
                if ((*env)->ExceptionCheck(env)) ok = false;
            }
            if (ok) {
                user = (jstring) (*env)->GetObjectArrayElement(env, turn_usernames, i);
                if ((*env)->ExceptionCheck(env)) ok = false;
            }
            if (ok) {
                pass = (jstring) (*env)->GetObjectArrayElement(env, turn_passwords, i);
                if ((*env)->ExceptionCheck(env)) ok = false;
            }

            if (ok) {
                c_turns[i].client_transport = (uint8_t) ct_vals[i];
                c_turns[i].allocation_transport = (uint8_t) at_vals[i];
                c_turns[i].ipv4 = v4_vals[i] ? 1 : 0;
                c_turns[i].ipv6 = v6_vals[i] ? 1 : 0;

                ok = to_c_addr(env, lip, lp_vals[i], ls_vals[i], &c_turns[i].local_address)
                    && to_c_addr(env, sip, sp_vals[i], ss_vals[i], &c_turns[i].server_address)
                    && copy_utf8_string(env, user, &owned_users[i], &c_turns[i].username_len)
                    && copy_utf8_string(env, pass, &owned_passes[i], &c_turns[i].password_len);
                c_turns[i].username = owned_users[i];
                c_turns[i].password = owned_passes[i];
            }

            if (lip) (*env)->DeleteLocalRef(env, lip);
            if (sip) (*env)->DeleteLocalRef(env, sip);
            if (user) (*env)->DeleteLocalRef(env, user);
            if (pass) (*env)->DeleteLocalRef(env, pass);
        }
        free(ct_vals); free(at_vals); free(v4_vals); free(v6_vals);
        free(lp_vals); free(ls_vals); free(sp_vals); free(ss_vals);
    }

    int32_t rc = BOSON_ICE_ERR_INVALID_ARGUMENT;
    if (ok) {
        rc = boson_ice_component_gather_candidates(
            PTR(BosonIceAgent, handle), (uint32_t) stream_id, (uint32_t) component_id,
            c_sockets, c_sockets_len, c_stuns, c_stuns_len, c_turns, (size_t) tn);
    }

    if (tn > 0) {
        for (jsize i = 0; i < tn; i++) {
            free(owned_users[i]);
            free(owned_passes[i]);
        }
        free(owned_users);
        free(owned_passes);
        free(c_turns);
    }
    free(c_sockets);
    free(c_stuns);
    return (jint) rc;
}

static jint add_candidate_jni(JNIEnv *env, jlong handle, jint stream_id, bool local,
                              jint component_id, jint candidate_type, jint transport, jint tcp_type,
                              jlong priority,
                              jbyteArray addr, jint port, jint scope_id,
                              jbyteArray base_addr, jint base_port, jint base_scope_id,
                              jbyteArray related_addr, jint related_port, jint related_scope_id,
                              jstring foundation) {
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    BosonIceCandidate cand;
    if (!to_c_candidate(env, component_id, candidate_type, transport, tcp_type, priority,
                        addr, port, scope_id, base_addr, base_port, base_scope_id,
                        related_addr, related_port, related_scope_id, foundation, &cand))
        return BOSON_ICE_ERR_INVALID_ARGUMENT;

    return (jint) (local
        ? boson_ice_stream_add_local_candidate(PTR(BosonIceAgent, handle), (uint32_t) stream_id, &cand)
        : boson_ice_stream_add_remote_candidate(PTR(BosonIceAgent, handle), (uint32_t) stream_id, &cand));
}

JNIEXPORT jint JNICALL JN(streamAddLocalCandidate)(JNIEnv *env, jclass type, jlong handle, jint stream_id,
                                                   jint component_id, jint candidate_type, jint transport,
                                                   jint tcp_type, jlong priority,
                                                   jbyteArray addr, jint port, jint scope_id,
                                                   jbyteArray base_addr, jint base_port, jint base_scope_id,
                                                   jbyteArray related_addr, jint related_port, jint related_scope_id,
                                                   jstring foundation) {
    (void) type;
    return add_candidate_jni(env, handle, stream_id, true, component_id, candidate_type, transport, tcp_type,
                             priority, addr, port, scope_id, base_addr, base_port, base_scope_id,
                             related_addr, related_port, related_scope_id, foundation);
}

JNIEXPORT jint JNICALL JN(streamEndOfLocalCandidates)(JNIEnv *env, jclass type, jlong handle, jint stream_id) {
    (void) type;
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    return (jint) boson_ice_stream_end_of_local_candidates(PTR(BosonIceAgent, handle), (uint32_t) stream_id);
}

JNIEXPORT jint JNICALL JN(streamAddRemoteCandidate)(JNIEnv *env, jclass type, jlong handle, jint stream_id,
                                                    jint component_id, jint candidate_type, jint transport,
                                                    jint tcp_type, jlong priority,
                                                    jbyteArray addr, jint port, jint scope_id,
                                                    jbyteArray base_addr, jint base_port, jint base_scope_id,
                                                    jbyteArray related_addr, jint related_port, jint related_scope_id,
                                                    jstring foundation) {
    (void) type;
    return add_candidate_jni(env, handle, stream_id, false, component_id, candidate_type, transport, tcp_type,
                             priority, addr, port, scope_id, base_addr, base_port, base_scope_id,
                             related_addr, related_port, related_scope_id, foundation);
}

JNIEXPORT jint JNICALL JN(streamEndOfRemoteCandidates)(JNIEnv *env, jclass type, jlong handle, jint stream_id) {
    (void) type;
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    return (jint) boson_ice_stream_end_of_remote_candidates(PTR(BosonIceAgent, handle), (uint32_t) stream_id);
}

JNIEXPORT jint JNICALL JN(streamAllocatedSocket)(JNIEnv *env, jclass type, jlong handle,
                                                 jint stream_id, jint component_id, jint transport,
                                                 jbyteArray from_addr, jint from_port, jint from_scope_id,
                                                 jbyteArray to_addr, jint to_port, jint to_scope_id,
                                                 jbyteArray local_addr, jint local_port, jint local_scope_id,
                                                 jlong now_nanos) {
    (void) type;
    if (stream_id < 0 || component_id <= 0 || transport < 0 || transport > 1) {
        throw_iae(env, "Invalid streamId, componentId, or transport");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    BosonIceAddr c_from, c_to, c_local;
    if (!to_c_addr(env, from_addr, from_port, from_scope_id, &c_from)) return BOSON_ICE_ERR_INVALID_ARGUMENT;
    if (!to_c_addr(env, to_addr, to_port, to_scope_id, &c_to)) return BOSON_ICE_ERR_INVALID_ARGUMENT;
    const BosonIceAddr *local_ptr = NULL;
    if (local_addr) {
        if (!to_c_addr(env, local_addr, local_port, local_scope_id, &c_local))
            return BOSON_ICE_ERR_INVALID_ARGUMENT;
        local_ptr = &c_local;
    }
    return (jint) boson_ice_stream_allocated_socket(PTR(BosonIceAgent, handle),
                                                    (uint32_t) stream_id, (uint32_t) component_id,
                                                    (uint8_t) transport, &c_from, &c_to,
                                                    local_ptr, now_nanos);
}

JNIEXPORT jint JNICALL JN(componentState)(JNIEnv *env, jclass type, jlong handle,
                                          jint stream_id, jint component_id) {
    (void) type;
    if (stream_id < 0 || component_id <= 0) {
        throw_iae(env, "Invalid streamId or componentId");
        return BOSON_ICE_ERR_INVALID_ARGUMENT;
    }
    return (jint) boson_ice_component_state(PTR(BosonIceAgent, handle),
                                            (uint32_t) stream_id, (uint32_t) component_id);
}

JNIEXPORT jobject JNICALL JN(componentSelectedPair)(JNIEnv *env, jclass type, jlong handle,
                                                    jint stream_id, jint component_id) {
    (void) type;
    if (stream_id < 0 || component_id <= 0) {
        throw_iae(env, "Invalid streamId or componentId");
        return NULL;
    }
    BosonIceCandidate local_cand, remote_cand;
    BosonIceSelectedTurn turn;
    uint8_t has_turn = 0;
    int32_t rc = boson_ice_component_selected_pair(PTR(BosonIceAgent, handle),
                                                   (uint32_t) stream_id, (uint32_t) component_id,
                                                   &local_cand, &remote_cand, &turn, &has_turn);
    if (rc == 0) return NULL;
    if (rc < 0) {
        throw_ice(env, rc, 0);
        return NULL;
    }
    jobject js_local = from_c_candidate(env, &local_cand);
    if (!js_local) return NULL;
    jobject js_remote = from_c_candidate(env, &remote_cand);
    if (!js_remote) {
        (*env)->DeleteLocalRef(env, js_local);
        return NULL;
    }
    jobject js_turn = NULL;
    if (has_turn) {
        js_turn = from_c_selected_turn(env, &turn);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->DeleteLocalRef(env, js_local);
            (*env)->DeleteLocalRef(env, js_remote);
            return NULL;
        }
    }
    jclass cls = lock_weak_class(env, jni.selected_pair.cls);
    if (!cls) {
        (*env)->DeleteLocalRef(env, js_local);
        (*env)->DeleteLocalRef(env, js_remote);
        if (js_turn) (*env)->DeleteLocalRef(env, js_turn);
        return NULL;
    }
    jobject obj = (*env)->NewObject(env, cls, jni.selected_pair.init, js_local, js_remote, js_turn);
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, js_local);
    (*env)->DeleteLocalRef(env, js_remote);
    if (js_turn) (*env)->DeleteLocalRef(env, js_turn);
    return obj;
}

JNIEXPORT jint JNICALL JN(agentClose)(JNIEnv *env, jclass type, jlong handle, jlong now_nanos) {
    (void) env;
    (void) type;
    return (jint) boson_ice_agent_close(PTR(BosonIceAgent, handle), now_nanos);
}

JNIEXPORT jobject JNICALL JN(agentPoll)(JNIEnv *env, jclass type, jlong handle, jlong now_nanos) {
    (void) type;
    BosonIcePollEvent ev;
    int32_t rc = boson_ice_agent_poll(PTR(BosonIceAgent, handle), now_nanos, &ev);
    if (rc < 0) {
        throw_ice(env, rc, 0);
        return NULL;
    }

    jobject js_from = NULL;
    jobject js_to = NULL;
    jobject js_local = NULL;
    jobject js_remote = NULL;
    jobject js_turn = NULL;

    if (ev.kind == BOSON_ICE_POLL_ALLOCATE_SOCKET || ev.kind == BOSON_ICE_POLL_REMOVE_SOCKET) {
        js_from = from_c_addr(env, &ev.from);
        if (!(*env)->ExceptionCheck(env)) js_to = from_c_addr(env, &ev.to);
    } else if (ev.kind == BOSON_ICE_POLL_GATHERED_CANDIDATE) {
        js_local = from_c_candidate(env, &ev.local_candidate);
    } else if (ev.kind == BOSON_ICE_POLL_SELECTED_PAIR) {
        js_local = from_c_candidate(env, &ev.local_candidate);
        if (!(*env)->ExceptionCheck(env)) js_remote = from_c_candidate(env, &ev.remote_candidate);
        if (!(*env)->ExceptionCheck(env) && ev.has_selected_turn)
            js_turn = from_c_selected_turn(env, &ev.selected_turn);
    }

    if ((*env)->ExceptionCheck(env)) {
        if (js_from) (*env)->DeleteLocalRef(env, js_from);
        if (js_to) (*env)->DeleteLocalRef(env, js_to);
        if (js_local) (*env)->DeleteLocalRef(env, js_local);
        if (js_remote) (*env)->DeleteLocalRef(env, js_remote);
        if (js_turn) (*env)->DeleteLocalRef(env, js_turn);
        return NULL;
    }

    jclass cls = lock_weak_class(env, jni.poll_event.cls);
    if (!cls) {
        if (js_from) (*env)->DeleteLocalRef(env, js_from);
        if (js_to) (*env)->DeleteLocalRef(env, js_to);
        if (js_local) (*env)->DeleteLocalRef(env, js_local);
        if (js_remote) (*env)->DeleteLocalRef(env, js_remote);
        if (js_turn) (*env)->DeleteLocalRef(env, js_turn);
        return NULL;
    }

    jobject obj = (*env)->NewObject(env, cls, jni.poll_event.init,
                                    (jint) ev.kind, (jint) ev.stream_id, (jint) ev.component_id,
                                    (jint) ev.transport, (jint) ev.component_state,
                                    (jlong) ev.wait_until_nanos,
                                    js_from, js_to, js_local, js_remote, js_turn);
    (*env)->DeleteLocalRef(env, cls);
    if (js_from) (*env)->DeleteLocalRef(env, js_from);
    if (js_to) (*env)->DeleteLocalRef(env, js_to);
    if (js_local) (*env)->DeleteLocalRef(env, js_local);
    if (js_remote) (*env)->DeleteLocalRef(env, js_remote);
    if (js_turn) (*env)->DeleteLocalRef(env, js_turn);
    return obj;
}

JNIEXPORT jobject JNICALL JN(agentPollTransmit)(JNIEnv *env, jclass type, jlong handle,
                                                jlong now_nanos, jobject out, jint out_pos, jint out_len) {
    (void) type;
    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, out, out_pos, out_len, false, &out_ptr, &out_size)) return NULL;

    BosonIceTransmitInfo info;
    int32_t rc = boson_ice_agent_poll_transmit(PTR(BosonIceAgent, handle), now_nanos,
                                               out_ptr, out_size, &info);
    if (rc == 0) return NULL;
    if (rc < 0) {
        jint req = (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT && info.len <= (size_t) INT_MAX)
            ? (jint) info.len : 0;
        throw_ice(env, rc, req);
        return NULL;
    }
    return from_c_transmit_info(env, &info);
}

JNIEXPORT jobject JNICALL JN(streamHandleRecv)(JNIEnv *env, jclass type, jlong handle,
                                               jint stream_id, jint component_id, jint transport,
                                               jbyteArray from_addr, jint from_port, jint from_scope_id,
                                               jbyteArray to_addr, jint to_port, jint to_scope_id,
                                               jobject packet, jint packet_pos, jint packet_len,
                                               jobject data_out, jint data_out_pos, jint data_out_len,
                                               jlong now_nanos) {
    (void) type;
    if (stream_id < 0 || component_id <= 0 || transport < 0 || transport > 1) {
        throw_iae(env, "Invalid streamId, componentId, or transport");
        return NULL;
    }
    BosonIceAddr c_from, c_to;
    const BosonIceAddr *from_ptr = NULL;
    const BosonIceAddr *to_ptr = NULL;
    if (from_addr != NULL || to_addr != NULL) {
        if (!to_c_addr(env, from_addr, from_port, from_scope_id, &c_from)) return NULL;
        if (!to_c_addr(env, to_addr, to_port, to_scope_id, &c_to)) return NULL;
        from_ptr = &c_from;
        to_ptr = &c_to;
    }

    uint8_t *pkt_ptr = NULL;
    size_t pkt_size = 0;
    if (!direct_slice(env, packet, packet_pos, packet_len, false, &pkt_ptr, &pkt_size)) return NULL;

    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, data_out, data_out_pos, data_out_len, true, &out_ptr, &out_size)) return NULL;

    if (pkt_size > 0 && out_size > 0) {
        uintptr_t p_start = (uintptr_t) pkt_ptr;
        uintptr_t p_end = p_start + pkt_size;
        uintptr_t o_start = (uintptr_t) out_ptr;
        uintptr_t o_end = o_start + out_size;
        if (p_start < o_end && o_start < p_end) {
            throw_iae(env, "packet and dataOut buffers must not overlap");
            return NULL;
        }
    }

    BosonIceRecvResult res;
    int32_t rc = boson_ice_stream_handle_recv(PTR(BosonIceAgent, handle),
                                              (uint32_t) stream_id, (uint32_t) component_id,
                                              (uint8_t) transport, from_ptr, to_ptr,
                                              pkt_ptr, pkt_size, out_ptr, out_size,
                                              now_nanos, &res);
    if (rc < 0) {
        throw_ice(env, rc, 0);
        return NULL;
    }
    jclass cls = lock_weak_class(env, jni.recv_result.cls);
    if (!cls) return NULL;
    jobject obj = (*env)->NewObject(env, cls, jni.recv_result.init,
                                    res.handled ? JNI_TRUE : JNI_FALSE,
                                    res.have_more_data ? JNI_TRUE : JNI_FALSE,
                                    (jint) res.data_len);
    (*env)->DeleteLocalRef(env, cls);
    return obj;
}

JNIEXPORT jlong JNICALL JN(streamHandleRecvInPlace)(JNIEnv *env, jclass type, jlong handle,
                                                    jint stream_id, jint component_id, jint transport,
                                                    jbyteArray from_addr, jint from_port, jint from_scope_id,
                                                    jbyteArray to_addr, jint to_port, jint to_scope_id,
                                                    jobject packet, jint packet_pos, jint packet_len,
                                                    jobject data_out, jint data_out_pos, jint data_out_len,
                                                    jlong now_nanos) {
    (void) type;
    if (stream_id < 0 || component_id <= 0 || transport < 0 || transport > 1) {
        throw_iae(env, "Invalid streamId, componentId, or transport");
        return -1;
    }
    BosonIceAddr c_from, c_to;
    const BosonIceAddr *from_ptr = NULL;
    const BosonIceAddr *to_ptr = NULL;
    if (from_addr != NULL || to_addr != NULL) {
        if (!to_c_addr(env, from_addr, from_port, from_scope_id, &c_from)) return -1;
        if (!to_c_addr(env, to_addr, to_port, to_scope_id, &c_to)) return -1;
        from_ptr = &c_from;
        to_ptr = &c_to;
    }

    uint8_t *pkt_ptr = NULL;
    size_t pkt_size = 0;
    if (!direct_slice(env, packet, packet_pos, packet_len, false, &pkt_ptr, &pkt_size)) return -1;

    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, data_out, data_out_pos, data_out_len, true, &out_ptr, &out_size)) return -1;

    if (pkt_size > 0 && out_size > 0) {
        uintptr_t p_start = (uintptr_t) pkt_ptr;
        uintptr_t p_end = p_start + pkt_size;
        uintptr_t o_start = (uintptr_t) out_ptr;
        uintptr_t o_end = o_start + out_size;
        if (p_start < o_end && o_start < p_end) {
            throw_iae(env, "packet and dataOut buffers must not overlap");
            return -1;
        }
    }

    BosonIceRecvInPlaceResult res;
    int32_t rc = boson_ice_stream_handle_recv_in_place(PTR(BosonIceAgent, handle),
                                                       (uint32_t) stream_id, (uint32_t) component_id,
                                                       (uint8_t) transport, from_ptr, to_ptr,
                                                       pkt_ptr, pkt_size, out_ptr, out_size,
                                                       now_nanos, &res);
    if (rc < 0) {
        throw_ice(env, rc, 0);
        return -1;
    }
    if (res.data_len > 0x3FFFFFFFu || res.data_offset > 0x3FFFFFFFu) {
        throw_ice(env, BOSON_ICE_ERR_INVALID_ARGUMENT, 0);
        return -1;
    }
    uint64_t packed = ((uint64_t) res.data_len)
        | (((uint64_t) res.data_offset) << 30)
        | (res.handled ? (1ULL << 60) : 0ULL)
        | (res.have_more_data ? (1ULL << 61) : 0ULL)
        | (res.in_place ? (1ULL << 62) : 0ULL);
    return (jlong) packed;
}

JNIEXPORT jobject JNICALL JN(streamPollRecv)(JNIEnv *env, jclass type, jlong handle,
                                             jint stream_id, jobject data_out,
                                             jint data_out_pos, jint data_out_len) {
    (void) type;
    if (stream_id < 0) {
        throw_iae(env, "streamId must be nonnegative");
        return NULL;
    }
    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, data_out, data_out_pos, data_out_len, false, &out_ptr, &out_size)) return NULL;

    uint32_t cid = 0;
    size_t written = 0;
    int32_t rc = boson_ice_stream_poll_recv(PTR(BosonIceAgent, handle), (uint32_t) stream_id,
                                            out_ptr, out_size, &cid, &written);
    if (rc == 0) return NULL;
    if (rc < 0) {
        jint req = (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT && written <= (size_t) INT_MAX)
            ? (jint) written : 0;
        throw_ice(env, rc, req);
        return NULL;
    }
    jclass cls = lock_weak_class(env, jni.pending_packet.cls);
    if (!cls) return NULL;
    jobject obj = (*env)->NewObject(env, cls, jni.pending_packet.init, (jint) cid, (jint) written);
    (*env)->DeleteLocalRef(env, cls);
    return obj;
}

JNIEXPORT jobject JNICALL JN(componentSendData)(JNIEnv *env, jclass type, jlong handle,
                                                jint stream_id, jint component_id,
                                                jobject payload, jint payload_pos, jint payload_len,
                                                jobject packet_out, jint packet_out_pos, jint packet_out_len,
                                                jlong now_nanos) {
    (void) type;
    if (stream_id < 0 || component_id <= 0) {
        throw_iae(env, "Invalid streamId or componentId");
        return NULL;
    }
    uint8_t *in_ptr = NULL;
    size_t in_size = 0;
    if (!direct_slice(env, payload, payload_pos, payload_len, false, &in_ptr, &in_size)) return NULL;

    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, packet_out, packet_out_pos, packet_out_len, false, &out_ptr, &out_size)) return NULL;

    BosonIceTransmitInfo info;
    int32_t rc = boson_ice_component_send_data(PTR(BosonIceAgent, handle),
                                               (uint32_t) stream_id, (uint32_t) component_id,
                                               in_ptr, in_size, out_ptr, out_size,
                                               now_nanos, &info);
    if (rc < 0) {
        jint req = (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT && info.len <= (size_t) INT_MAX)
            ? (jint) info.len : 0;
        throw_ice(env, rc, req);
        return NULL;
    }
    return from_c_transmit_info(env, &info);
}

JNIEXPORT jint JNICALL JN(componentSendDataCached)(JNIEnv *env, jclass type, jlong handle,
                                                   jint stream_id, jint component_id,
                                                   jobject payload, jint payload_pos, jint payload_len,
                                                   jobject packet_out, jint packet_out_pos, jint packet_out_len,
                                                   jlong now_nanos, jlong expected_route_version,
                                                   jobjectArray route_info_out, jlongArray route_version_out) {
    (void) type;
    if (stream_id < 0 || component_id <= 0 || !route_info_out || !route_version_out) {
        throw_iae(env, "Invalid streamId, componentId, or route output buffers");
        return 0;
    }
    uint8_t *in_ptr = NULL;
    size_t in_size = 0;
    if (!direct_slice(env, payload, payload_pos, payload_len, false, &in_ptr, &in_size)) return 0;

    uint8_t *out_ptr = NULL;
    size_t out_size = 0;
    if (!direct_slice(env, packet_out, packet_out_pos, packet_out_len, false, &out_ptr, &out_size)) return 0;

    uint64_t route_version = 0;
    size_t written = 0;
    uint8_t route_changed = 0;
    BosonIceTransmitInfo info;
    int32_t rc = boson_ice_component_send_data_cached(PTR(BosonIceAgent, handle),
                                                      (uint32_t) stream_id, (uint32_t) component_id,
                                                      in_ptr, in_size, out_ptr, out_size,
                                                      now_nanos, (uint64_t) expected_route_version,
                                                      &route_version, &written, &route_changed, &info);
    if (rc < 0) {
        jint req = (rc == BOSON_ICE_ERR_BUFFER_TOO_SHORT && written <= (size_t) INT_MAX)
            ? (jint) written : 0;
        throw_ice(env, rc, req);
        return 0;
    }
    if (written > (size_t) INT_MAX) {
        throw_ice(env, BOSON_ICE_ERR_INVALID_ARGUMENT, 0);
        return 0;
    }
    if (route_changed) {
        if ((*env)->GetArrayLength(env, route_info_out) < 1
                || (*env)->GetArrayLength(env, route_version_out) < 1) {
            throw_iae(env, "Route output arrays must have length >= 1");
            return 0;
        }
        jobject tx_info = from_c_transmit_info(env, &info);
        if ((*env)->ExceptionCheck(env) || !tx_info) return 0;
        (*env)->SetObjectArrayElement(env, route_info_out, 0, tx_info);
        (*env)->DeleteLocalRef(env, tx_info);
        if ((*env)->ExceptionCheck(env)) return 0;
        jlong ver = (jlong) route_version;
        (*env)->SetLongArrayRegion(env, route_version_out, 0, 1, &ver);
        if ((*env)->ExceptionCheck(env)) return 0;
        return (written == (size_t) INT_MAX) ? INT_MIN : (-(jint) written - 1);
    }
    return (jint) written;
}
