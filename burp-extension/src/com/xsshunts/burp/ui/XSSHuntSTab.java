package com.xsshunts.burp.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.xsshunts.burp.engine.EngineRunner;
import com.xsshunts.burp.engine.RawRequests;
import com.xsshunts.burp.model.Finding;
import com.xsshunts.burp.model.QueuedRequest;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * The XSSHuntS suite tab: scan queue, engine controls, results and log.
 */
public final class XSSHuntSTab {

    private static final String[] QUEUE_COLS = {"#", "Method", "URL"};
    private static final String[] RESULT_COLS = {"Time", "Severity", "Confirmed", "Parameter", "Payload", "URL"};

    private final MontoyaApi api;
    private final JPanel panel = new JPanel(new BorderLayout(8, 8));
    private final List<QueuedRequest> queue = new ArrayList<>();
    private final List<Finding> findings = new ArrayList<>();
    private final DefaultTableModel queueModel = new DefaultTableModel(QUEUE_COLS, 0) {
        @Override
        public boolean isCellEditable(int row, int col) {
            return false;
        }
    };
    private final DefaultTableModel resultModel = new DefaultTableModel(RESULT_COLS, 0) {
        @Override
        public boolean isCellEditable(int row, int col) {
            return false;
        }
    };
    private final JTextArea logArea = new JTextArea();
    private final JTextField engineField = new JTextField("xsshunts", 28);
    private final JComboBox<String> schemeBox = new JComboBox<>(new String[]{"auto", "https", "http"});
    private final JCheckBox noBrowserBox = new JCheckBox("Mining/reflection-only (-m)");
    private final JCheckBox verboseBox = new JCheckBox("Verbose engine output (payloads)");
    private final JTextField timeoutField = new JTextField("900", 5);
    private final AtomicBoolean scanning = new AtomicBoolean(false);
    private EngineRunner runner;
    private volatile Thread workerThread;

    public XSSHuntSTab(MontoyaApi api) {
        this.api = api;
        String saved = persistGet("engine.path", "");
        engineField.setText(saved == null || saved.isBlank() ? "xsshunts" : saved);
        // Burp's GUI process often has a minimal PATH (macOS: /usr/bin:/bin),
        // so resolve a real absolute path up-front if we can find one.
        Path detected = resolveEngine(false);
        if (detected != null) {
            engineField.setText(detected.toString());
        }
        timeoutField.setText(persistGet("engine.timeout", "900"));
        schemeBox.setSelectedItem(persistGet("engine.scheme", "auto"));
        noBrowserBox.setSelected("true".equals(persistGet("engine.nobrowser", "false")));
        verboseBox.setSelected(!"false".equals(persistGet("engine.verbose", "true")));
        buildUi();
    }

    public JPanel panel() {
        return panel;
    }

    // ------------------------------------------------------------------ UI

    private void buildUi() {
        // Top control bar
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        controls.add(new JLabel("Engine binary:"));
        controls.add(engineField);
        JButton browse = new JButton("Browse...");
        browse.addActionListener(e -> chooseEngine());
        controls.add(browse);
        controls.add(new JLabel("Scheme:"));
        controls.add(schemeBox);
        controls.add(new JLabel("Timeout(s):"));
        controls.add(timeoutField);
        controls.add(noBrowserBox);
        controls.add(verboseBox);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        JButton scanBtn = new JButton("Scan Queue");
        scanBtn.addActionListener(e -> scanAll());
        JButton stopBtn = new JButton("Stop");
        stopBtn.addActionListener(e -> stopScan());
        JButton clearQueueBtn = new JButton("Clear Queue");
        clearQueueBtn.addActionListener(e -> clearQueue());
        JButton clearResultsBtn = new JButton("Clear Results");
        clearResultsBtn.addActionListener(e -> clearResults());
        JButton exportJsonBtn = new JButton("Export JSON");
        exportJsonBtn.addActionListener(e -> exportJson());
        JButton exportCsvBtn = new JButton("Export CSV");
        exportCsvBtn.addActionListener(e -> exportCsv());
        buttons.add(scanBtn);
        buttons.add(stopBtn);
        buttons.add(clearQueueBtn);
        buttons.add(clearResultsBtn);
        buttons.add(exportJsonBtn);
        buttons.add(exportCsvBtn);

        JPanel north = new JPanel(new BorderLayout());
        north.add(controls, BorderLayout.NORTH);
        north.add(buttons, BorderLayout.SOUTH);

        // Center: queue + results
        JTable queueTable = new JTable(queueModel);
        queueTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        queueTable.setAutoCreateRowSorter(true);
        queueTable.getColumnModel().getColumn(0).setMaxWidth(50);
        queueTable.getColumnModel().getColumn(1).setMaxWidth(80);
        addCopyPopup(queueTable, queueModel);

        JTable resultTable = new JTable(resultModel);
        resultTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        resultTable.setAutoCreateRowSorter(true);
        resultTable.getColumnModel().getColumn(0).setMaxWidth(90);
        resultTable.getColumnModel().getColumn(1).setMaxWidth(80);
        resultTable.getColumnModel().getColumn(2).setMaxWidth(90);
        resultTable.getColumnModel().getColumn(3).setMaxWidth(160);
        addCopyPopup(resultTable, resultModel);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(queueTable), new JScrollPane(resultTable));
        split.setResizeWeight(0.35);
        split.setBorder(BorderFactory.createTitledBorder("Queue (top) / Findings (bottom)"));

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane logScroll = new JScrollPane(logArea);
        logScroll.setBorder(BorderFactory.createTitledBorder("Log"));

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, split, logScroll);
        mainSplit.setResizeWeight(0.75);

        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(north, BorderLayout.NORTH);
        panel.add(mainSplit, BorderLayout.CENTER);
    }

    private void chooseEngine() {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Select the xsshunts engine binary");
        if (fc.showOpenDialog(panel) == JFileChooser.APPROVE_OPTION) {
            engineField.setText(fc.getSelectedFile().getAbsolutePath());
            persistSet("engine.path", engineField.getText());
        }
    }

    private void addCopyPopup(JTable table, DefaultTableModel model) {
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                maybeShow(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShow(e);
            }

            private void maybeShow(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                if (row < 0) {
                    return;
                }
                JPopupMenu menu = new JPopupMenu();
                JMenuItem copyRow = new JMenuItem("Copy row");
                copyRow.addActionListener(a -> {
                    StringBuilder sb = new StringBuilder();
                    for (int c = 0; c < model.getColumnCount(); c++) {
                        if (c > 0) {
                            sb.append(" | ");
                        }
                        Object v = model.getValueAt(table.convertRowIndexToModel(row), c);
                        sb.append(v == null ? "" : v);
                    }
                    Toolkit.getDefaultToolkit().getSystemClipboard()
                            .setContents(new StringSelection(sb.toString()), null);
                });
                menu.add(copyRow);
                menu.show(e.getComponent(), e.getX(), e.getY());
            }
        });
    }

    // -------------------------------------------------------------- Queue

    /** Adds Burp request/responses to the scan queue (thread-safe). */
    public void enqueue(List<HttpRequestResponse> requestResponses) {
        enqueue(requestResponses, "Burp");
    }

    /** Adds Burp request/responses to the scan queue, tagging the source tool. */
    public void enqueue(List<HttpRequestResponse> requestResponses, String source) {
        SwingUtilities.invokeLater(() -> {
            int added = 0;
            for (HttpRequestResponse rr : requestResponses) {
                try {
                    String url = rr.request() == null ? "" : rr.request().url();
                    String method = rr.request() == null ? "GET" : rr.request().method();
                    String raw = rr.request() == null ? null : rr.request().toString();
                    if (raw == null || raw.isBlank()) {
                        continue;
                    }
                    String scheme = inferScheme(url);
                    QueuedRequest q = new QueuedRequest(method, url, scheme, RawRequests.normalize(raw));
                    queue.add(q);
                    queueModel.addRow(new Object[]{q.id, q.method, q.url});
                    added++;
                } catch (Exception e) {
                    log("queue error: " + e.getMessage());
                }
            }
            log("queued " + added + " request(s) from " + source + "; queue=" + queue.size());
        });
    }

    private static String inferScheme(String url) {
        if (url != null && url.toLowerCase().startsWith("http://")) {
            return "http";
        }
        return "https";
    }

    /**
     * Resolves the engine binary to an executable path.
     *
     * Burp's GUI process inherits a minimal PATH (macOS: /usr/bin:/bin etc.),
     * so a bare "xsshunts" would fail to exec. This probes the well-known
     * install locations (~/go/bin, /usr/local/bin, /opt/homebrew/bin, ...,
     * plus every directory on PATH) and returns the first hit.
     *
     * @param strict true = the field must resolve (used when scanning);
     *               false = best-effort detection for startup auto-fill.
     */
    private Path resolveEngine(boolean strict) {
        String field = engineField.getText().trim();
        String expanded = expandHome(field.isEmpty() ? "xsshunts" : field);
        Path requested = Path.of(expanded);

        if (requested.isAbsolute() || field.contains("/") || field.contains("\\")) {
            if (isExecutable(requested)) {
                return requested;
            }
            return null;
        }

        // Bare name: search common dirs, then PATH. When strict, a bare name
        // is still resolved to an absolute path so ProcessBuilder cannot fail
        // on Burp's minimal PATH.
        List<Path> dirs = new ArrayList<>();
        String home = System.getProperty("user.home");
        dirs.add(Path.of(home, "go", "bin"));
        dirs.add(Path.of("/usr/local/bin"));
        dirs.add(Path.of("/opt/homebrew/bin"));
        dirs.add(Path.of(home, ".local", "bin"));
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String d : pathEnv.split(java.io.File.pathSeparator)) {
                if (!d.isBlank()) {
                    dirs.add(Path.of(d));
                }
            }
        }
        for (Path dir : dirs) {
            Path candidate = dir.resolve(requested.getFileName().toString());
            if (isExecutable(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private static boolean isExecutable(Path p) {
        try {
            return Files.isRegularFile(p) && Files.isExecutable(p);
        } catch (Exception e) {
            return false;
        }
    }

    private static String expandHome(String s) {
        if (s.equals("~") || s.startsWith("~/")) {
            return System.getProperty("user.home") + s.substring(1);
        }
        return s;
    }

    private void clearQueue() {
        queue.clear();
        queueModel.setRowCount(0);
        QueuedRequest.resetCounter();
        log("queue cleared");
    }

    private void clearResults() {
        findings.clear();
        resultModel.setRowCount(0);
    }

    // -------------------------------------------------------------- Scan

    public synchronized void scanAll() {
        if (!scanning.compareAndSet(false, true)) {
            log("a scan is already running");
            return;
        }
        persistSettings();
        List<QueuedRequest> snapshot = new ArrayList<>(queue);
        if (snapshot.isEmpty()) {
            scanning.set(false);
            log("queue is empty - right-click requests in Proxy/Repeater and choose XSSHuntS");
            return;
        }
        Path binary = resolveEngine(true);
        if (binary == null) {
            scanning.set(false);
            String field = engineField.getText().trim();
            String message = field.isEmpty() || "xsshunts".equals(field)
                    ? "The xsshunts engine binary was not found.\n\n"
                        + "Install it:\n"
                        + "  go install github.com/zapstiko/xsshunts@latest\n"
                        + "Install browser drivers:\n"
                        + "  xsshunts --install-browsers\n\n"
                        + "Then set 'Engine binary' in this tab to the full path, e.g.\n"
                        + "  " + System.getProperty("user.home") + "/go/bin/xsshunts"
                    : "Engine binary not found or not executable:\n" + field + "\n\n"
                        + "Check the path in the 'Engine binary' field.";
            JOptionPane.showMessageDialog(panel, message, "XSSHuntS", JOptionPane.ERROR_MESSAGE);
            return;
        }
        engineField.setText(binary.toString());
        persistSettings();
        runner = new EngineRunner(binary);
        boolean noBrowser = noBrowserBox.isSelected();
        long parsedTimeout = 900;
        try {
            parsedTimeout = Long.parseLong(timeoutField.getText().trim());
        } catch (NumberFormatException e) {
            // keep default
        }
        final long timeout = parsedTimeout;
        log("scan started: " + snapshot.size() + " request(s), engine=" + binary
                + ", mode=" + (noBrowser ? "mining/reflection-only" : "browser-verified"));

        workerThread = new Thread(() -> runScan(snapshot, runner, noBrowser, timeout));
        workerThread.setDaemon(true);
        workerThread.setName("xsshunts-scan");
        workerThread.start();
    }

    private void runScan(List<QueuedRequest> snapshot, EngineRunner engineRunner,
                         boolean noBrowser, long timeout) {
        // Live engine output (payload lines, reflections, contexts) into the log.
        java.util.function.Consumer<String> outputLine = verboseBox.isSelected()
                ? line -> {
                    if (engineLineWanted(line)) {
                        logEngine(line);
                    }
                }
                : null;
        try {
            for (QueuedRequest q : snapshot) {
                if (!scanning.get()) {
                    break; // stopped
                }
                final long startedAt = System.currentTimeMillis();
                log("[" + q.id + "] scanning " + q.method + " " + q.url);
                EngineRunner.EngineResult result;
                try {
                    result = engineRunner.scan(q.rawRequest, "auto".equals(q.scheme) ? "" : q.scheme,
                            noBrowser, timeout, outputLine);
                } catch (Exception e) {
                    log("[" + q.id + "] engine error: " + e.getMessage());
                    continue;
                }
                long tookMs = System.currentTimeMillis() - startedAt;
                if (result.timedOut()) {
                    log("[" + q.id + "] engine timed out after " + timeout + "s");
                }
                if (!result.waf().isEmpty()) {
                    log("[" + q.id + "] WAF detected: " + String.join(", ", result.waf()));
                }
                for (Finding f : result.confirmed()) {
                    addFinding(f, true, q);
                }
                for (Finding f : result.candidates()) {
                    addFinding(f, false, q);
                }
                log("[" + q.id + "] done in " + (tookMs / 1000) + "s — confirmed="
                        + result.confirmed().size() + " candidates=" + result.candidates().size());
            }
        } finally {
            scanning.set(false);
            log("scan finished");
        }
    }

    private void addFinding(Finding f, boolean confirmed, QueuedRequest source) {
        synchronized (findings) {
            findings.add(f);
        }
        String time = new SimpleDateFormat("HH:mm:ss").format(new Date());
        String severity = f.severityOrFallback().toUpperCase();
        SwingUtilities.invokeLater(() -> resultModel.addRow(new Object[]{
                time,
                severity,
                confirmed ? "DIALOG" : "reflection",
                f.parameter == null ? "" : f.parameter,
                truncate(f.payload == null ? "" : f.payload, 120),
                f.url == null ? source.url : f.url,
        }));
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private void stopScan() {
        scanning.set(false);
        if (runner != null) {
            runner.stop();
        }
        Thread t = workerThread;
        if (t != null) {
            t.interrupt();
        }
        log("stop requested");
    }

    // ------------------------------------------------------------- Export

    private void exportJson() {
        List<Finding> copy;
        synchronized (findings) {
            copy = new ArrayList<>(findings);
        }
        if (copy.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "No findings to export.", "XSSHuntS", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("xsshunts-findings.json"));
        if (fc.showSaveDialog(panel) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        String json = new GsonBuilder().setPrettyPrinting().create().toJson(copy);
        writeOut(fc.getSelectedFile().toPath(), json);
    }

    private void exportCsv() {
        List<Finding> copy;
        synchronized (findings) {
            copy = new ArrayList<>(findings);
        }
        if (copy.isEmpty()) {
            JOptionPane.showMessageDialog(panel, "No findings to export.", "XSSHuntS", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        StringBuilder sb = new StringBuilder("severity,confirmed,method,url,parameter,context,payload,dialog\n");
        for (Finding f : copy) {
            sb.append(csv(f.severityOrFallback())).append(',')
                    .append(f.confirmed()).append(',')
                    .append(csv(f.method)).append(',')
                    .append(csv(f.url)).append(',')
                    .append(csv(f.parameter)).append(',')
                    .append(csv(f.context)).append(',')
                    .append(csv(f.payload)).append(',')
                    .append(csv(f.dialog)).append('\n');
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("xsshunts-findings.csv"));
        if (fc.showSaveDialog(panel) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        writeOut(fc.getSelectedFile().toPath(), sb.toString());
    }

    private static String csv(String s) {
        if (s == null) {
            return "";
        }
        String v = s.replace("\"", "\"\"");
        if (v.contains(",") || v.contains("\n") || v.contains("\"")) {
            v = "\"" + v + "\"";
        }
        return v;
    }

    private void writeOut(Path path, String content) {
        try {
            Files.writeString(path, content, StandardCharsets.UTF_8);
            log("exported " + findings.size() + " finding(s) to " + path);
        } catch (IOException e) {
            JOptionPane.showMessageDialog(panel, "Export failed: " + e.getMessage(),
                    "XSSHuntS", JOptionPane.ERROR_MESSAGE);
        }
    }

    // --------------------------------------------------------------- Misc

    /** True for engine output lines worth showing (skips banner art). */
    private static boolean engineLineWanted(String line) {
        for (char c : "│─╭╮╰╯├┤┬┴┌┐└┘═║╔╗╚╝╠╣╦╩".toCharArray()) {
            if (line.indexOf(c) >= 0) {
                return false;
            }
        }
        String t = line.trim();
        return !t.startsWith("Usage:")
                && !t.startsWith("xsshunts -")
                && !t.toLowerCase().startsWith("example");
    }

    /** Appends an engine output line to the tab log (tab only, no Burp event log). */
    private void logEngine(String line) {
        SwingUtilities.invokeLater(() -> {
            try {
                if (logArea.getDocument().getLength() > 500_000) {
                    logArea.setText("[log truncated]\n");
                }
                String time = new SimpleDateFormat("HH:mm:ss").format(new Date());
                logArea.append("[" + time + "] [engine] " + line + "\n");
                logArea.setCaretPosition(logArea.getDocument().getLength());
            } catch (Exception ignored) {
            }
        });
    }

    private void log(String line) {
        SwingUtilities.invokeLater(() -> {
            String time = new SimpleDateFormat("HH:mm:ss").format(new Date());
            logArea.append("[" + time + "] " + line + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
        api.logging().logToOutput("[XSSHuntS] " + line);
    }

    private void persistSettings() {
        persistSet("engine.path", engineField.getText().trim());
        persistSet("engine.timeout", timeoutField.getText().trim());
        persistSet("engine.scheme", String.valueOf(schemeBox.getSelectedItem()));
        persistSet("engine.nobrowser", String.valueOf(noBrowserBox.isSelected()));
        persistSet("engine.verbose", String.valueOf(verboseBox.isSelected()));
    }

    private String persistGet(String key, String def) {
        try {
            String v = api.persistence().preferences().getString(key);
            return v == null ? def : v;
        } catch (Exception e) {
            return def;
        }
    }

    private void persistSet(String key, String value) {
        try {
            api.persistence().preferences().setString(key, value);
        } catch (Exception ignored) {
        }
    }
}
