public class DummyApp {
    public static void main(String[] args) throws Exception {
        String pid = java.lang.management.ManagementFactory
                .getRuntimeMXBean().getName().split("@")[0];
        System.out.println("DummyApp started, PID: " + pid);
        System.out.println("等待 agent 注入...");
        Thread.sleep(Long.MAX_VALUE);
    }
}