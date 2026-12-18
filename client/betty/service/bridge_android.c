#include "bridge_android.h"
#include "_cgo_export.h"

static JavaVM *vm;
static jclass core;
static jmethodID protectMethod, secretMethod;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *machine, void *reserved) {
    JNIEnv *env = NULL;
    if ((*machine)->GetEnv(machine, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;
    jclass local = (*env)->FindClass(env, "local/rogue/betty/BettyCore");
    if (!local) return JNI_ERR;
    core = (*env)->NewGlobalRef(env, local);
    if (!core) return JNI_ERR;
    protectMethod = (*env)->GetStaticMethodID(env, core, "protectSocket", "(JI)Z");
    if (!protectMethod) return JNI_ERR;
    secretMethod = (*env)->GetStaticMethodID(env, core, "secret", "(ILjava/lang/String;[B)[B");
    if (!secretMethod) return JNI_ERR;
    vm = machine;
    return JNI_VERSION_1_6;
}

// Only the goroutine creating a physical socket needs a JVM attachment.
// Never retain a JNIEnv or a reference to a particular VPN service here.
int protectSocket(long long token, int fd) {
    JNIEnv *env = NULL;
    int status = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return 0;
    } else if (status != JNI_OK) return 0;
    jboolean ok = (*env)->CallStaticBooleanMethod(env, core, protectMethod, (jlong)token, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ok = JNI_FALSE;
    }
    if (status == JNI_EDETACHED) (*vm)->DetachCurrentThread(vm);
    return ok == JNI_TRUE;
}

static jbyteArray bytes(JNIEnv *env, const void *data, jint len) {
    jbyteArray array = (*env)->NewByteArray(env, len);
    if (array && len) (*env)->SetByteArrayRegion(env, array, 0, len, data);
    return array;
}

// Called synchronously on the command thread. A null result is a storage
// failure, while an empty array means the named item does not exist.
unsigned char *secret(JNIEnv *env, int operation, const char *name,
                      const void *input, int length, int *outLen) {
    *outLen = -1;
    jstring key = (*env)->NewStringUTF(env, name);
    if (!key) return NULL;
    jbyteArray data = bytes(env, input, length);
    if (!data) return NULL;
    jbyteArray result = (*env)->CallStaticObjectMethod(env, core, secretMethod, operation, key, data);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return NULL;
    }
    if (!result) return NULL;
    int n = (*env)->GetArrayLength(env, result);
    unsigned char *buf = NULL;
    if (n > 0) {
        buf = malloc(n);
        if (!buf) return NULL;
        (*env)->GetByteArrayRegion(env, result, 0, n, (jbyte *)buf);
        jbyte zeros[4096] = {0};
        for (int i = 0; i < n; i += sizeof(zeros))
            (*env)->SetByteArrayRegion(env, result, i, n-i < (int)sizeof(zeros) ? n-i : (int)sizeof(zeros), zeros);
    }
    *outLen = n;
    return buf;
}

JNIEXPORT jbyteArray JNICALL Java_local_rogue_betty_BettyCore_request(
        JNIEnv *env, jobject self, jbyteArray input) {
    int length = (*env)->GetArrayLength(env, input);
    if (length > (400 << 10)) return NULL;
    jbyte *data = (*env)->GetByteArrayElements(env, input, NULL);
    if (!data) return NULL;
    int n = 0;
    void *result = BettyCommand(env, data, length, &n);
    (*env)->ReleaseByteArrayElements(env, input, data, JNI_ABORT);
    jbyteArray reply = bytes(env, result, n);
    free(result);
    return reply;
}

JNIEXPORT void JNICALL Java_local_rogue_betty_BettyCore_run(
        JNIEnv *env, jobject self, jlong token, jint fd) {
    BettyRun(token, fd);
}

JNIEXPORT void JNICALL Java_local_rogue_betty_BettyCore_cancel(
        JNIEnv *env, jobject self, jlong token, jboolean failed) {
    BettyCancel(token, failed);
}
