package com.promptguard.proxy;

import com.promptguard.model.CapturedPacket;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * 本地代理服务器：负责监听端口并将每个 TCP 连接派发给线程池处理。
 */
public class ProxyServer {

    private final LlmForwarder llmForwarder;
    private final Consumer<CapturedPacket> onPacket;
    private final Consumer<String> onStatusChange;

    private ServerSocket serverSocket;
    private ExecutorService workerPool;
    private volatile boolean running = false;

    public ProxyServer(LlmForwarder llmForwarder,
                       Consumer<CapturedPacket> onPacket,
                       Consumer<String> onStatusChange) {
        this.llmForwarder = llmForwarder;
        this.onPacket = onPacket;
        this.onStatusChange = onStatusChange;
    }

    public synchronized void start(int port) throws IOException {
        if (running) {
            return;
        }
        serverSocket = new ServerSocket(port);
        workerPool = Executors.newCachedThreadPool();
        running = true;
        onStatusChange.accept("代理运行中：127.0.0.1:" + port);

        Thread acceptThread = new Thread(() -> {
            while (running) {
                try {
                    Socket client = serverSocket.accept();
                    workerPool.submit(new ConnectionHandler(client, llmForwarder, onPacket));
                } catch (IOException e) {
                    if (running) {
                        onStatusChange.accept("监听异常：" + e.getMessage());
                    }
                }
            }
        }, "proxy-accept-thread");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public synchronized void stop() {
        running = false;
        if (serverSocket != null && !serverSocket.isClosed()) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
        if (workerPool != null) {
            workerPool.shutdownNow();
        }
        onStatusChange.accept("代理已停止");
    }

    public boolean isRunning() {
        return running;
    }
}
