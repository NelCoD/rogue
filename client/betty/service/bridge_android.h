#include <jni.h>
#include <stdlib.h>

int protectSocket(long long token, int fd);
unsigned char *secret(JNIEnv *env, int operation, const char *name,
                      const void *input, int length, int *outLen);
