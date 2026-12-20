// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.Cursor;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import org.nknopen.android.proto.ByteStreamTransport;
import org.nknopen.android.proto.MockNknsTransport;
import org.nknopen.android.proto.ModelSpec;
import org.nknopen.android.proto.NknsClient;
import org.nknopen.android.proto.NknsFrame;
import org.nknopen.android.usb.UsbCdcTransport;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Native Android GUI for nknopen EXPEED 7 SAPP backup and recovery.
 * Native English by default with runtime flat-JSON multi-language support
 * (res/raw/locale_*.json + external drop-in locales/<lang>.json).
 * Zero third-party dependencies and zero color emojis.
 */
public final class MainActivity extends Activity {

    private static final String ACTION_USB_PERMISSION = "org.nknopen.android.USB_PERMISSION";

    private static final int REQ_PICK_EG_FLASH = 1001;
    private static final int REQ_PICK_EG_OFFLINE = 1002;
    private static final int REQ_PICK_SAF_TREE = 1003;
    private static final int REQ_EXPORT_DOC = 1004;
    private static final int REQ_SAVE_BUNDLED_SAPP = 1005;
    private static final int REQ_SAVE_NKNBKP = 1006;
    private static final int REQ_SAVE_CUSTOM_SAPP = 1007;

    private String pendingNknbkpScope = "NAND";
    private String pendingCustomProfile = "generic-cfb";
    private int pendingCustomDisc = 0x08;

    private static final int SIM_QUICK_NOR_BYTES = 2 * 1024 * 1024;
    private static final int SIM_QUICK_NAND_PAGES = 64;

    // Technical dark theme palette
    private static final int COL_BG = 0xFF0B1016;
    private static final int COL_SURFACE = 0xFF141C26;
    private static final int COL_SURFACE_ALT = 0xFF1B2533;
    private static final int COL_BORDER = 0xFF263547;
    private static final int COL_TEXT = 0xFFE6EDF3;
    private static final int COL_MUTED = 0xFF8B9BB0;
    private static final int COL_ACCENT = 0xFF2F9BFF;
    private static final int COL_GREEN = 0xFF2EA043;
    private static final int COL_AMBER = 0xFFD29922;
    private static final int COL_RED = 0xFFDA3633;
    private static final int COL_BTN_DARK = 0xFF1F2B3A;

    private enum JobKind {
        NONE, VALIDATE_EG, FLASH_EG, OFFLINE_PACK
    }

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final List<Button> busyManagedButtons = new ArrayList<>();
    private final StringBuilder logBuffer = new StringBuilder();

    private LocaleManager i18n;
    private UsbManager usbManager;
    private NknsClient client;
    private NknsClient.HelloInfo currentHello;
    private NknsClient.StatusInfo currentStatus;
    private NknsClient.BootVerifyInfo currentBoot;
    private NknsClient.NandInfo currentNand;
    private NknsClient.CardInfo currentCard;
    private boolean connectedIsSim = false;

    private boolean jobRunning = false;
    private AtomicBoolean jobCancel = new AtomicBoolean(false);
    private long jobStartNs = 0L;

    private Uri safTreeUri = null;
    private File lastExportFile = null;
    private String lastExportMime = "application/json";

    // Persistent view text preserved across runtime language switches
    private String lastBackupSummary = null;
    private String lastEgValidationText = null;
    private String lastFlashResultText = null;
    private String lastOfflineResultText = null;
    private int selectedOfflineModelIdx = 0;
    private boolean simQuickEnabled = true;

    // Picked EG image for USB flashing
    private String pickedEgName = null;
    private byte[] pickedEgRaw = null;
    private ModelSpec.ImageValidationResult pickedEgValidation = null;

    // UI references
    private TextView headerStatusPill;
    private Button[] tabButtons;
    private View[] tabPanels;
    private int activeTab = 0;

    // Active job progress bar strip
    private LinearLayout progressStrip;
    private TextView progressPhaseText;
    private ProgressBar progressBar;
    private TextView progressStatsText;
    private Button cancelJobBtn;

    // Tab 1: Connect
    private TextView telemetryView;
    private Button chordToggleBtn;
    private TextView chordContentView;
    private boolean chordExpanded = false;

    // Tab 2: Backup
    private TextView backupDirText;
    private CheckBox simQuickCheck;
    private TextView backupSummaryView;
    private Button exportLastBtn;

    // Tab 3: Flash EG & Offline Pack
    private TextView egValidationView;
    private Button flashEgBtn;
    private TextView flashResultView;
    private Spinner offlineModelSpinner;
    private TextView offlineResultView;

    // Tab 4: Live Camera (z8 cam)
    private CameraControlPanel cameraPanel;

    // Tab 5: Log
    private ScrollView logScrollView;
    private TextView logTextView;

    private boolean usbPermReceiverRegistered = false;
    private boolean usbDetachReceiverRegistered = false;

    private final BroadcastReceiver usbPermReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!ACTION_USB_PERMISSION.equals(intent.getAction())) {
                return;
            }
            UsbDevice dev = extractUsbDevice(intent);
            boolean granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false);
            if (granted && dev != null) {
                appendLog("INFO", "USB permission granted: " + formatUsbId(dev));
                connectUsbDevice(dev);
            } else {
                appendLog("WARN", "USB permission denied by user");
                toast("USB permission denied");
            }
        }
    };

    private final BroadcastReceiver usbDetachReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            UsbDevice dev = extractUsbDevice(intent);
            if (UsbManager.ACTION_USB_DEVICE_DETACHED.equals(action)) {
                appendLog("WARN", "USB detached: " + formatUsbId(dev));
                if (!connectedIsSim && client != null) {
                    disconnectCurrent("USB device detached");
                }
            } else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(action) && dev != null) {
                appendLog("INFO", "USB attached: " + formatUsbId(dev));
                if (client == null && UsbCdcTransport.isCandidateDevice(dev)) {
                    requestOrConnectUsb(dev);
                }
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        i18n = new LocaleManager(this);
        usbManager = (UsbManager) getSystemService(Context.USB_SERVICE);
        cameraPanel = new CameraControlPanel(makeCameraHost());
        buildUi();
        registerUsbReceivers();
        appendLog("INFO", "nknopen Android ready (NKNS v1 / lang=" + i18n.currentLocale() + ")");
        appendLog("INFO", "Backup dir: " + getDefaultBackupRoot().getAbsolutePath());
        handleUsbLaunchIntent(getIntent());
        refreshAllUiStates();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleUsbLaunchIntent(intent);
    }

    @Override
    protected void onDestroy() {
        jobCancel.set(true);
        if (cameraPanel != null) {
            cameraPanel.dispose();
        }
        unregisterUsbReceivers();
        closeClientQuietly();
        worker.shutdownNow();
        super.onDestroy();
    }

    private String t(String key) {
        return i18n.t(key);
    }

    private String tr(String key, String... kv) {
        return i18n.tr(key, kv);
    }

    private void registerUsbReceivers() {
        IntentFilter permFilter = new IntentFilter(ACTION_USB_PERMISSION);
        IntentFilter sysFilter = new IntentFilter();
        sysFilter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        sysFilter.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);

        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(usbPermReceiver, permFilter, Context.RECEIVER_NOT_EXPORTED);
            registerReceiver(usbDetachReceiver, sysFilter, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(usbPermReceiver, permFilter);
            registerReceiver(usbDetachReceiver, sysFilter);
        }
        usbPermReceiverRegistered = true;
        usbDetachReceiverRegistered = true;
    }

    private void unregisterUsbReceivers() {
        if (usbPermReceiverRegistered) {
            try {
                unregisterReceiver(usbPermReceiver);
            } catch (IllegalArgumentException ignored) {
            }
            usbPermReceiverRegistered = false;
        }
        if (usbDetachReceiverRegistered) {
            try {
                unregisterReceiver(usbDetachReceiver);
            } catch (IllegalArgumentException ignored) {
            }
            usbDetachReceiverRegistered = false;
        }
    }

    @SuppressWarnings("deprecation")
    private static UsbDevice extractUsbDevice(Intent intent) {
        if (intent == null) {
            return null;
        }
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice.class);
        }
        return intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
    }

    private void handleUsbLaunchIntent(Intent intent) {
        if (intent != null && UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(intent.getAction())) {
            UsbDevice dev = extractUsbDevice(intent);
            if (dev != null) {
                appendLog("INFO", "Launched from USB attach: " + formatUsbId(dev));
                requestOrConnectUsb(dev);
            }
        }
    }

    // ---- UI construction (low-chrome, single focal hierarchy) ----

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private GradientDrawable roundedBox(int fillColor, int strokeColor, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) {
            gd.setStroke(dp(1), strokeColor);
        }
        return gd;
    }

    private View makeHairline() {
        View v = new View(this);
        v.setBackgroundColor(COL_BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        lp.setMargins(0, dp(10), 0, dp(10));
        v.setLayoutParams(lp);
        return v;
    }

    private void buildUi() {
        busyManagedButtons.clear();

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COL_BG);
        root.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // Compact single-row header: NijiN brand mark + title + language selector + status pill
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setBackgroundColor(COL_SURFACE);
        header.setPadding(dp(14), dp(10), dp(14), dp(10));

        NijiNMarkView brandMark = new NijiNMarkView(this);
        LinearLayout.LayoutParams markLp = new LinearLayout.LayoutParams(dp(28), dp(28));
        markLp.setMargins(0, 0, dp(8), 0);
        brandMark.setLayoutParams(markLp);
        brandMark.setContentDescription("NijiN");
        header.addView(brandMark);

        TextView titleView = new TextView(this);
        titleView.setText("nknopen");
        titleView.setTextColor(COL_TEXT);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(titleView);

        // Runtime language selector (loads locales/*.json)
        final List<String> codes = i18n.availableLocales();
        List<String> langLabels = new ArrayList<>();
        int curLangIdx = 0;
        for (int i = 0; i < codes.size(); i++) {
            String code = codes.get(i);
            langLabels.add(i18n.displayName(code));
            if (code.equals(i18n.currentLocale())) {
                curLangIdx = i;
            }
        }
        Spinner langSpinner = new Spinner(this);
        ArrayAdapter<String> langAdapter = new ArrayAdapter<String>(
                this, android.R.layout.simple_spinner_item, langLabels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(COL_TEXT);
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
                return tv;
            }
        };
        langAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        langSpinner.setAdapter(langAdapter);
        langSpinner.setSelection(curLangIdx, false);
        langSpinner.setBackground(roundedBox(COL_BTN_DARK, COL_BORDER, 6));
        langSpinner.setPadding(dp(6), dp(3), dp(6), dp(3));
        LinearLayout.LayoutParams langLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        langLp.setMargins(0, 0, dp(8), 0);
        langSpinner.setLayoutParams(langLp);
        final int initialLangIdx = curLangIdx;
        langSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            private boolean first = true;

            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                if (first) {
                    first = false;
                    if (pos == initialLangIdx) {
                        return;
                    }
                }
                if (pos >= 0 && pos < codes.size()) {
                    String next = codes.get(pos);
                    if (!next.equals(i18n.currentLocale())) {
                        i18n.setLocale(next, true);
                        buildUi();
                        refreshAllUiStates();
                        if (logTextView != null) {
                            logTextView.setText(logBuffer.toString());
                        }
                    }
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        header.addView(langSpinner);

        headerStatusPill = new TextView(this);
        headerStatusPill.setText(t("mobile.status.disconnected"));
        headerStatusPill.setTextColor(COL_TEXT);
        headerStatusPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        headerStatusPill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        headerStatusPill.setPadding(dp(9), dp(4), dp(9), dp(4));
        headerStatusPill.setBackground(roundedBox(COL_BTN_DARK, COL_BORDER, 6));
        header.addView(headerStatusPill);
        root.addView(header);

        // 5 crisp tabs (zero color emojis)
        LinearLayout tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setBackgroundColor(COL_SURFACE);
        tabBar.setPadding(dp(4), dp(2), dp(4), dp(6));

        String[] tabLabels = new String[] {
                t("mobile.tab.connect"),
                t("mobile.tab.backup"),
                t("mobile.tab.flash"),
                t("gui.tab.cam"),
                t("mobile.tab.log")
        };
        tabButtons = new Button[tabLabels.length];
        for (int i = 0; i < tabLabels.length; i++) {
            final int idx = i;
            Button btn = new Button(this);
            btn.setText(tabLabels[i]);
            btn.setAllCaps(false);
            btn.setSingleLine(true);
            btn.setEllipsize(TextUtils.TruncateAt.END);
            btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            btn.setTypeface(Typeface.DEFAULT_BOLD);
            btn.setPadding(dp(3), dp(8), dp(3), dp(8));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp.setMargins(dp(2), 0, dp(2), 0);
            btn.setLayoutParams(lp);
            btn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    selectTab(idx);
                }
            });
            tabButtons[i] = btn;
            tabBar.addView(btn);
        }
        root.addView(tabBar);

        View divider = new View(this);
        divider.setBackgroundColor(COL_BORDER);
        divider.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        root.addView(divider);

        // Global progress strip (only visible during active job)
        progressStrip = new LinearLayout(this);
        progressStrip.setOrientation(LinearLayout.VERTICAL);
        progressStrip.setBackgroundColor(COL_SURFACE_ALT);
        progressStrip.setPadding(dp(14), dp(8), dp(14), dp(8));
        progressStrip.setVisibility(jobRunning ? View.VISIBLE : View.GONE);

        LinearLayout progTopRow = new LinearLayout(this);
        progTopRow.setOrientation(LinearLayout.HORIZONTAL);
        progTopRow.setGravity(Gravity.CENTER_VERTICAL);

        progressPhaseText = new TextView(this);
        progressPhaseText.setTextColor(COL_TEXT);
        progressPhaseText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        progressPhaseText.setTypeface(Typeface.DEFAULT_BOLD);
        progressPhaseText.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        progTopRow.addView(progressPhaseText);

        cancelJobBtn = makeSmallButton(t("mobile.common.cancel"), COL_RED);
        cancelJobBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                jobCancel.set(true);
                cancelJobBtn.setEnabled(false);
                appendLog("WARN", "Cancellation requested...");
            }
        });
        progTopRow.addView(cancelJobBtn);
        progressStrip.addView(progTopRow);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(1000);
        progressBar.setProgress(0);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(8));
        pbLp.setMargins(0, dp(6), 0, dp(4));
        progressBar.setLayoutParams(pbLp);
        progressStrip.addView(progressBar);

        progressStatsText = new TextView(this);
        progressStatsText.setTextColor(COL_MUTED);
        progressStatsText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        progressStatsText.setTypeface(Typeface.MONOSPACE);
        progressStrip.addView(progressStatsText);

        root.addView(progressStrip);

        FrameLayout contentHost = new FrameLayout(this);
        contentHost.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        tabPanels = new View[] {
                buildConnectTab(),
                buildBackupTab(),
                buildRecoveryTab(),
                cameraPanel.buildView(busyManagedButtons),
                buildLogTab()
        };
        for (View panel : tabPanels) {
            contentHost.addView(panel, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        root.addView(contentHost);

        setContentView(root);
        selectTab(activeTab);
    }

    private void selectTab(int idx) {
        activeTab = idx;
        for (int i = 0; i < tabButtons.length; i++) {
            boolean active = (i == idx);
            tabButtons[i].setBackground(roundedBox(active ? COL_ACCENT : COL_BTN_DARK,
                    active ? COL_ACCENT : COL_BORDER, 6));
            tabButtons[i].setTextColor(active ? Color.WHITE : COL_MUTED);
            tabPanels[i].setVisibility(active ? View.VISIBLE : View.GONE);
        }
    }

    private ScrollView wrapScroll(LinearLayout content) {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.addView(content, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return sv;
    }

    private LinearLayout makePageContainer() {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(dp(12), dp(12), dp(12), dp(18));
        return ll;
    }

    private Button makeActionButton(String label, int bgColor, boolean registerBusy) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundedBox(bgColor, COL_BORDER, 6));
        b.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        b.setLayoutParams(lp);
        if (registerBusy) {
            busyManagedButtons.add(b);
        }
        return b;
    }

    private Button makeSmallButton(String label, int bgColor) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundedBox(bgColor, COL_BORDER, 5));
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        return b;
    }

    private TextView makeMonoBox(String initialText) {
        TextView tv = new TextView(this);
        tv.setText(initialText);
        tv.setTextColor(COL_TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setBackground(roundedBox(COL_SURFACE, COL_BORDER, 6));
        tv.setPadding(dp(10), dp(10), dp(10), dp(10));
        tv.setTextIsSelectable(true);
        return tv;
    }

    // ---- Tab 1: Connect ----

    private View buildConnectTab() {
        LinearLayout page = makePageContainer();

        // Primary CTA + compact secondary row (4 controls total, zero wrapper clutter)
        Button scanUsbBtn = makeActionButton(t("mobile.connect.btn_usb_android"), COL_ACCENT, true);
        scanUsbBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                scanAndConnectUsb();
            }
        });
        page.addView(scanUsbBtn);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button simBtn = makeActionButton(t("mobile.connect.btn_mock"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams r0 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        r0.setMargins(0, dp(4), dp(4), dp(4));
        simBtn.setLayoutParams(r0);
        simBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                connectMockZ8();
            }
        });

        Button refreshBtn = makeActionButton(t("mobile.connect.btn_refresh"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams r1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        r1.setMargins(dp(2), dp(4), dp(2), dp(4));
        refreshBtn.setLayoutParams(r1);
        refreshBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                refreshDeviceTelemetry();
            }
        });

        Button disconnectBtn = makeActionButton(t("mobile.connect.btn_disconnect"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams r2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        r2.setMargins(dp(4), dp(4), 0, dp(4));
        disconnectBtn.setLayoutParams(r2);
        disconnectBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                disconnectCurrent("Disconnected");
            }
        });
        row.addView(simBtn);
        row.addView(refreshBtn);
        row.addView(disconnectBtn);
        page.addView(row);

        page.addView(makeHairline());

        telemetryView = makeMonoBox(t("mobile.connect.disconnected_hint"));
        page.addView(telemetryView);

        page.addView(makeHairline());

        chordToggleBtn = makeActionButton(t("mobile.connect.chords_summary"), COL_BTN_DARK, false);
        chordToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                chordExpanded = !chordExpanded;
                chordContentView.setVisibility(chordExpanded ? View.VISIBLE : View.GONE);
            }
        });
        page.addView(chordToggleBtn);

        chordContentView = makeMonoBox(buildChordReferenceText());
        chordContentView.setVisibility(chordExpanded ? View.VISIBLE : View.GONE);
        LinearLayout.LayoutParams ccLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ccLp.setMargins(0, dp(6), 0, 0);
        chordContentView.setLayoutParams(ccLp);
        page.addView(chordContentView);

        return wrapScroll(page);
    }

    private String buildChordReferenceText() {
        StringBuilder sb = new StringBuilder();
        sb.append("Card: 512B/sec, <= 2 TiB, MBR P0 (0x80) FAT32/exFAT, 1 SAPPLED*.BIN\n");
        sb.append("--------------------------------------------------\n");
        for (ModelSpec m : ModelSpec.ALL) {
            sb.append(String.format(Locale.US, "[%s] 0x%02X | %d KiB | %s\n  %s\n  Boot %d..%d | EG %d..%d | Tail %d..%d\n",
                    m.name, m.disc, m.norUnitSize / 1024, m.cardSlot, m.entryChord,
                    m.bootStartUnit, m.bootEndUnit,
                    m.egStartUnit, m.egEndUnit,
                    m.tailStartUnit, m.tailEndUnit));
        }
        return sb.toString().trim();
    }

    // ---- Tab 2: Backup ----

    private View buildBackupTab() {
        LinearLayout page = makePageContainer();

        // Single primary CTA
        Button fullAllBtn = makeActionButton(t("mobile.backup.btn_all"), COL_GREEN, true);
        fullAllBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runBackupAll();
            }
        });
        page.addView(fullAllBtn);

        // Compact 2x2 secondary backup operations
        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        Button norOnlyBtn = makeActionButton(t("mobile.backup.btn_nor"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b1.setMargins(0, dp(4), dp(4), dp(4));
        norOnlyBtn.setLayoutParams(b1);
        norOnlyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runBackupNorOnly();
            }
        });

        Button physOnlyBtn = makeActionButton(t("mobile.backup.btn_nand_phys"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams b2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b2.setMargins(dp(4), dp(4), 0, dp(4));
        physOnlyBtn.setLayoutParams(b2);
        physOnlyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runBackupNandPhysOnly();
            }
        });
        row1.addView(norOnlyBtn);
        row1.addView(physOnlyBtn);
        page.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        Button logOnlyBtn = makeActionButton(t("mobile.backup.btn_nand_log"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams b3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b3.setMargins(0, dp(4), dp(4), dp(4));
        logOnlyBtn.setLayoutParams(b3);
        logOnlyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runBackupNandLogicalOnly();
            }
        });

        Button verifyBootBtn = makeActionButton(t("mobile.backup.btn_verify_boot"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams b4 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b4.setMargins(dp(4), dp(4), 0, dp(4));
        verifyBootBtn.setLayoutParams(b4);
        verifyBootBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runVerifyBootOnly();
            }
        });
        row2.addView(logOnlyBtn);
        row2.addView(verifyBootBtn);
        page.addView(row2);

        // Camera-side FAT32 SD card dump (zero phone storage / zero USB transfer bottleneck)
        LinearLayout rowSd = new LinearLayout(this);
        rowSd.setOrientation(LinearLayout.HORIZONTAL);
        Button sdNandBtn = makeActionButton(t("mobile.backup.btn_to_camera_sd"), COL_ACCENT, true);
        LinearLayout.LayoutParams s1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        s1.setMargins(0, dp(4), dp(4), dp(4));
        sdNandBtn.setLayoutParams(s1);
        sdNandBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runCardBackupOnCamera(NknsFrame.CARD_BACKUP_NAND, t("mobile.backup.btn_to_camera_sd"));
            }
        });

        Button sdAllBtn = makeActionButton(t("mobile.backup.btn_all_to_sd"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams s2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        s2.setMargins(dp(4), dp(4), 0, dp(4));
        sdAllBtn.setLayoutParams(s2);
        sdAllBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runCardBackupOnCamera(NknsFrame.CARD_BACKUP_ALL, t("mobile.backup.btn_all_to_sd"));
            }
        });
        rowSd.addView(sdNandBtn);
        rowSd.addView(sdAllBtn);
        page.addView(rowSd);

        simQuickCheck = new CheckBox(this);
        simQuickCheck.setText(t("mobile.backup.chk_sim_quick"));
        simQuickCheck.setTextColor(COL_AMBER);
        simQuickCheck.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        simQuickCheck.setChecked(simQuickEnabled);
        simQuickCheck.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                simQuickEnabled = simQuickCheck.isChecked();
            }
        });
        simQuickCheck.setVisibility(View.GONE);
        page.addView(simQuickCheck);

        page.addView(makeHairline());

        LinearLayout safRow = new LinearLayout(this);
        safRow.setOrientation(LinearLayout.HORIZONTAL);
        Button pickTreeBtn = makeActionButton(t("mobile.backup.btn_saf_dir"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p1.setMargins(0, dp(2), dp(4), dp(6));
        pickTreeBtn.setLayoutParams(p1);
        pickTreeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                        | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                        | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                startActivityForResult(intent, REQ_PICK_SAF_TREE);
            }
        });

        exportLastBtn = makeActionButton(t("mobile.backup.btn_export_last"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams p2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p2.setMargins(dp(4), dp(2), 0, dp(6));
        exportLastBtn.setLayoutParams(p2);
        exportLastBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                exportLastBackupArtifact();
            }
        });
        safRow.addView(pickTreeBtn);
        safRow.addView(exportLastBtn);
        page.addView(safRow);

        backupDirText = makeMonoBox("");
        LinearLayout.LayoutParams bdLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bdLp.setMargins(0, 0, 0, dp(8));
        backupDirText.setLayoutParams(bdLp);
        page.addView(backupDirText);

        backupSummaryView = makeMonoBox(lastBackupSummary != null ? lastBackupSummary : t("mobile.backup.empty"));
        page.addView(backupSummaryView);

        return wrapScroll(page);
    }

    // ---- Tab 3: Flash EG & Offline Pack ----

    private View buildRecoveryTab() {
        LinearLayout page = makePageContainer();

        Button pickEgBtn = makeActionButton(t("mobile.flash.btn_pick_saf"), COL_ACCENT, true);
        pickEgBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                launchOpenDocument(REQ_PICK_EG_FLASH);
            }
        });
        page.addView(pickEgBtn);

        egValidationView = makeMonoBox(lastEgValidationText != null ? lastEgValidationText : t("mobile.flash.no_eg"));
        LinearLayout.LayoutParams evLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        evLp.setMargins(0, dp(6), 0, dp(6));
        egValidationView.setLayoutParams(evLp);
        page.addView(egValidationView);

        flashEgBtn = makeActionButton(t("mobile.flash.btn_flash"), COL_RED, true);
        flashEgBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmAndFlashEg();
            }
        });
        page.addView(flashEgBtn);

        flashResultView = makeMonoBox(lastFlashResultText != null ? lastFlashResultText : t("mobile.flash.waiting"));
        LinearLayout.LayoutParams frLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        frLp.setMargins(0, dp(6), 0, 0);
        flashResultView.setLayoutParams(frLp);
        page.addView(flashResultView);

        page.addView(makeHairline());

        // Offline card-only pack builder (zero USB required)
        LinearLayout modelRow = new LinearLayout(this);
        modelRow.setOrientation(LinearLayout.HORIZONTAL);
        modelRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView modelLbl = new TextView(this);
        modelLbl.setText(t("mobile.cardpack.lbl_model"));
        modelLbl.setTextColor(COL_MUTED);
        modelLbl.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        modelLbl.setPadding(0, 0, dp(10), 0);
        modelRow.addView(modelLbl);

        offlineModelSpinner = new Spinner(this);
        List<String> modelNames = new ArrayList<>();
        for (ModelSpec m : ModelSpec.ALL) {
            modelNames.add(m.name);
        }
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(
                this, android.R.layout.simple_spinner_item, modelNames) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(COL_TEXT);
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
                return tv;
            }
        };
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        offlineModelSpinner.setAdapter(adapter);
        offlineModelSpinner.setSelection(selectedOfflineModelIdx);
        offlineModelSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                selectedOfflineModelIdx = pos;
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        offlineModelSpinner.setBackground(roundedBox(COL_SURFACE_ALT, COL_BORDER, 6));
        offlineModelSpinner.setPadding(dp(8), dp(6), dp(8), dp(6));
        offlineModelSpinner.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        modelRow.addView(offlineModelSpinner);
        page.addView(modelRow);

        LinearLayout packRow = new LinearLayout(this);
        packRow.setOrientation(LinearLayout.HORIZONTAL);
        Button saveSappBtn = makeActionButton(t("mobile.cardpack.btn_save_sapp"), COL_ACCENT, true);
        LinearLayout.LayoutParams ssLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ssLp.setMargins(0, dp(6), dp(4), dp(6));
        saveSappBtn.setLayoutParams(ssLp);
        saveSappBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                launchSaveBundledSapp();
            }
        });

        Button genOfflineBtn = makeActionButton(t("mobile.cardpack.btn_gen_android"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams goLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        goLp.setMargins(dp(4), dp(6), 0, dp(6));
        genOfflineBtn.setLayoutParams(goLp);
        genOfflineBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                launchOpenDocument(REQ_PICK_EG_OFFLINE);
            }
        });
        packRow.addView(saveSappBtn);
        packRow.addView(genOfflineBtn);
        page.addView(packRow);

        LinearLayout extRow = new LinearLayout(this);
        extRow.setOrientation(LinearLayout.HORIZONTAL);
        Button writeNknbkpBtn = makeActionButton(t("mobile.cardpack.btn_write_nknbkp"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams nbLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        nbLp.setMargins(0, dp(2), dp(4), dp(6));
        writeNknbkpBtn.setLayoutParams(nbLp);
        writeNknbkpBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                promptAndSaveNknbkp();
            }
        });

        Button customSappBtn = makeActionButton(t("mobile.cardpack.btn_save_custom"), COL_BTN_DARK, true);
        LinearLayout.LayoutParams csLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        csLp.setMargins(dp(4), dp(2), 0, dp(6));
        customSappBtn.setLayoutParams(csLp);
        customSappBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                promptAndSaveCustomSapp();
            }
        });
        extRow.addView(writeNknbkpBtn);
        extRow.addView(customSappBtn);
        page.addView(extRow);

        offlineResultView = makeMonoBox(lastOfflineResultText != null ? lastOfflineResultText : t("mobile.cardpack.none"));
        page.addView(offlineResultView);

        return wrapScroll(page);
    }

    private CameraControlPanel.Host makeCameraHost() {
        return new CameraControlPanel.Host() {
            @Override
            public Context getContext() {
                return MainActivity.this;
            }

            @Override
            public String t(String key) {
                return MainActivity.this.t(key);
            }

            @Override
            public String currentLocale() {
                return i18n.currentLocale();
            }

            @Override
            public void appendLog(String level, String message) {
                MainActivity.this.appendLog(level, message);
            }

            @Override
            public void toast(String message) {
                MainActivity.this.toast(message);
            }

            @Override
            public void runCameraJob(String title, final CameraControlPanel.ThrowingWork work) {
                runJob(title, JobKind.NONE, new JobBody() {
                    @Override
                    public void run(AtomicBoolean cancel) throws Exception {
                        work.run();
                    }
                });
            }

            @Override
            public void postMain(Runnable r) {
                mainHandler.post(r);
            }
        };
    }

    // ---- Tab 4: Log ----

    private View buildLogTab() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(12), dp(12), dp(12), dp(12));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);

        Button clearBtn = makeActionButton(t("mobile.log.btn_clear"), COL_BTN_DARK, false);
        LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        l1.setMargins(0, 0, dp(4), dp(8));
        clearBtn.setLayoutParams(l1);
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                logBuffer.setLength(0);
                logTextView.setText("");
            }
        });

        Button copyBtn = makeActionButton(t("mobile.log.btn_copy"), COL_BTN_DARK, false);
        LinearLayout.LayoutParams l2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        l2.setMargins(dp(4), 0, dp(4), dp(8));
        copyBtn.setLayoutParams(l2);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("nknopen-log", logBuffer.toString()));
                    toast(t("mobile.log.copied"));
                }
            }
        });

        Button shareBtn = makeActionButton(t("mobile.log.btn_share"), COL_ACCENT, false);
        LinearLayout.LayoutParams l3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        l3.setMargins(dp(4), 0, 0, dp(8));
        shareBtn.setLayoutParams(l3);
        shareBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent share = new Intent(Intent.ACTION_SEND);
                share.setType("text/plain");
                share.putExtra(Intent.EXTRA_SUBJECT, "nknopen log");
                share.putExtra(Intent.EXTRA_TEXT, logBuffer.toString());
                startActivity(Intent.createChooser(share, t("mobile.log.btn_share")));
            }
        });

        bar.addView(clearBtn);
        bar.addView(copyBtn);
        bar.addView(shareBtn);
        page.addView(bar);

        logScrollView = new ScrollView(this);
        logScrollView.setBackground(roundedBox(COL_SURFACE, COL_BORDER, 6));
        logScrollView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        logScrollView.setPadding(dp(10), dp(10), dp(10), dp(10));

        logTextView = new TextView(this);
        logTextView.setTextColor(COL_TEXT);
        logTextView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logTextView.setTypeface(Typeface.MONOSPACE);
        logTextView.setTextIsSelectable(true);
        logTextView.setText(logBuffer.toString());
        logScrollView.addView(logTextView);
        page.addView(logScrollView);

        return page;
    }

    // ---- Connection management ----

    private void scanAndConnectUsb() {
        if (usbManager == null) {
            appendLog("ERR", "Android USB Host service unavailable");
            toast("USB Host unsupported");
            return;
        }
        List<UsbDevice> candidates = UsbCdcTransport.findCandidates(usbManager);
        if (candidates.isEmpty()) {
            int totalUsb = usbManager.getDeviceList().size();
            appendLog("WARN", "No nknopen (1209:0001) or USB CDC device found (total USB=" + totalUsb + ")");
            toast("No USB CDC device found");
            return;
        }
        UsbDevice chosen = candidates.get(0);
        appendLog("INFO", "Found USB candidate: " + formatUsbId(chosen) + " (" + candidates.size() + " total)");
        requestOrConnectUsb(chosen);
    }

    private void requestOrConnectUsb(UsbDevice dev) {
        if (usbManager == null || dev == null) {
            return;
        }
        if (usbManager.hasPermission(dev)) {
            connectUsbDevice(dev);
        } else {
            Intent permIntent = new Intent(ACTION_USB_PERMISSION);
            permIntent.setPackage(getPackageName());
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) {
                flags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pi = PendingIntent.getBroadcast(this, 0, permIntent, flags);
            appendLog("INFO", "Requesting Android USB permission: " + formatUsbId(dev));
            usbManager.requestPermission(dev, pi);
        }
    }

    private void connectUsbDevice(final UsbDevice dev) {
        runJob(t("mobile.connect.btn_usb_android"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                closeClientQuietly();
                UsbCdcTransport transport = UsbCdcTransport.open(usbManager, dev);
                openClientAndProbe(transport, false);
            }
        });
    }

    private void connectMockZ8() {
        runJob(t("mobile.connect.btn_mock"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                closeClientQuietly();
                MockNknsTransport transport = new MockNknsTransport(ModelSpec.Z8);
                openClientAndProbe(transport, true);
            }
        });
    }

    private void openClientAndProbe(ByteStreamTransport transport, boolean isSim) throws IOException {
        NknsClient newClient = new NknsClient(transport);
        try {
            NknsClient.HelloInfo h = newClient.hello();
            NknsClient.StatusInfo st = newClient.status();
            NknsClient.BootVerifyInfo bv = newClient.norVerifyBoot();
            NknsClient.NandInfo ni = newClient.nandInfo();
            NknsClient.CardInfo ci = newClient.cardInfo();

            client = newClient;
            connectedIsSim = isSim;
            currentHello = h;
            currentStatus = st;
            currentBoot = bv;
            currentNand = ni;
            currentCard = ci;

            appendLog("INFO", String.format(Locale.US,
                    "Connected: %s [%s] tag=%s boot_crc=%s tail_crc=%s",
                    h.modelName, h.qualLabel, h.buildTag,
                    NknsFrame.hexU32(bv.bootCrc32), NknsFrame.hexU32(bv.tailCrc32)));
        } catch (IOException e) {
            try {
                newClient.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private void refreshDeviceTelemetry() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        runJob(t("mobile.connect.btn_refresh"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                NknsClient c = client;
                currentHello = c.hello();
                currentStatus = c.status();
                currentBoot = c.norVerifyBoot();
                currentNand = c.nandInfo();
                currentCard = c.cardInfo();
                appendLog("INFO", "Refreshed: boot_crc=" + NknsFrame.hexU32(currentBoot.bootCrc32));
            }
        });
    }

    private void disconnectCurrent(String reason) {
        if (jobRunning) {
            jobCancel.set(true);
        }
        closeClientQuietly();
        appendLog("INFO", reason);
        refreshAllUiStates();
    }

    private void closeClientQuietly() {
        NknsClient c = client;
        client = null;
        connectedIsSim = false;
        currentHello = null;
        currentStatus = null;
        currentBoot = null;
        currentNand = null;
        currentCard = null;
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignored) {
            }
        }
    }

    // ---- Backup operations ----

    private File getDefaultBackupRoot() {
        File docs = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
        if (docs == null) {
            docs = getFilesDir();
        }
        return new File(docs, "nknopen-backups");
    }

    private File getDefaultOfflineRoot() {
        File docs = getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS);
        if (docs == null) {
            docs = getFilesDir();
        }
        return new File(docs, "nknopen-offline");
    }

    private String timestampTag() {
        return new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
    }

    private long effectiveNorLimit() {
        if (connectedIsSim && simQuickEnabled) {
            return SIM_QUICK_NOR_BYTES;
        }
        return 0L;
    }

    private int effectiveNandPageLimit() {
        if (connectedIsSim && simQuickEnabled) {
            return SIM_QUICK_NAND_PAGES;
        }
        return 0;
    }

    private void runBackupAll() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        final long norLimit = effectiveNorLimit();
        final int nandLimit = effectiveNandPageLimit();
        runJob(t("mobile.backup.btn_all"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String model = currentHello != null ? currentHello.modelName : "EXPEED7";
                String folderName = model + "-" + timestampTag();
                File outDir = new File(getDefaultBackupRoot(), folderName);

                NknsClient.BackupAllResult res = client.backupAll(
                        outDir, norLimit, nandLimit, nandLimit, makeProgressBridge(), cancel);

                String safNote = "";
                if (safTreeUri != null) {
                    copyDirToSafTree(safTreeUri, folderName, new File[] {
                            res.norFile, res.nandPhysFile, res.nandLogicalFile, res.manifestFile
                    });
                    safNote = "\nSAF Sync: " + folderName;
                }

                lastExportFile = res.manifestFile;
                lastExportMime = "application/json";

                final String summary = String.format(Locale.US,
                        "Full Backup OK\nDir: %s%s\n"
                                + "NOR: %d B | CRC=%s | NOR_HASH=%s\n"
                                + "  SHA256=%s\n"
                                + "Phys NAND: %d B | CRC=%s\n"
                                + "  SHA256=%s\n"
                                + "Log NAND: %d B | CRC=%s\n"
                                + "  SHA256=%s\n"
                                + "BootFW CRC=%s | Tail CRC=%s",
                        res.outDir.getAbsolutePath(), safNote,
                        res.norDigest.bytes, NknsFrame.hexU32(res.norDigest.crc32),
                        res.norDigest.deviceHashVerified ? "PASS" : "FAIL",
                        res.norDigest.sha256Hex,
                        res.nandPhysDigest.bytes, NknsFrame.hexU32(res.nandPhysDigest.crc32),
                        res.nandPhysDigest.sha256Hex,
                        res.nandLogicalDigest.bytes, NknsFrame.hexU32(res.nandLogicalDigest.crc32),
                        res.nandLogicalDigest.sha256Hex,
                        NknsFrame.hexU32(res.bootVerify.bootCrc32),
                        NknsFrame.hexU32(res.bootVerify.tailCrc32));

                lastBackupSummary = summary;
                appendLog("INFO", "Full backup complete: " + res.outDir.getAbsolutePath());
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void runBackupNorOnly() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        final long norLimit = effectiveNorLimit();
        runJob(t("mobile.backup.btn_nor"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String folderName = "NOR-" + timestampTag();
                File outDir = new File(getDefaultBackupRoot(), folderName);
                if (!outDir.exists() && !outDir.mkdirs()) {
                    throw new IOException("Failed to create dir: " + outDir.getAbsolutePath());
                }
                File outFile = new File(outDir, "nor_full.bin");
                NknsClient.StreamDigest d;
                try (OutputStream os = new BufferedOutputStream(new FileOutputStream(outFile), 65536)) {
                    d = client.backupNor(os, norLimit, makeProgressBridge(), cancel);
                }
                if (safTreeUri != null) {
                    copyDirToSafTree(safTreeUri, folderName, new File[] { outFile });
                }
                lastExportFile = outFile;
                lastExportMime = "application/octet-stream";
                final String summary = String.format(Locale.US,
                        "NOR Backup OK\nFile: %s\nSize: %d B\nCRC-32: %s (NOR_HASH verified)\nSHA-256: %s",
                        outFile.getAbsolutePath(), d.bytes, NknsFrame.hexU32(d.crc32), d.sha256Hex);
                lastBackupSummary = summary;
                appendLog("INFO", "NOR backup complete: " + outFile.getAbsolutePath());
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void runBackupNandPhysOnly() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        final int pageLimit = effectiveNandPageLimit();
        runJob(t("mobile.backup.btn_nand_phys"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String folderName = "NAND-PHYS-" + timestampTag();
                File outDir = new File(getDefaultBackupRoot(), folderName);
                if (!outDir.exists() && !outDir.mkdirs()) {
                    throw new IOException("Failed to create dir: " + outDir.getAbsolutePath());
                }
                File outFile = new File(outDir, "nand_phys.bin");
                NknsClient.StreamDigest d;
                try (OutputStream os = new BufferedOutputStream(new FileOutputStream(outFile), 65536)) {
                    d = client.backupNandPhys(os, 0, pageLimit, makeProgressBridge(), cancel);
                }
                if (safTreeUri != null) {
                    copyDirToSafTree(safTreeUri, folderName, new File[] { outFile });
                }
                lastExportFile = outFile;
                lastExportMime = "application/octet-stream";
                final String summary = String.format(Locale.US,
                        "Phys NAND Backup OK\nFile: %s\nSize: %d B (%d pages x 2112 B)\nCRC-32: %s\nSHA-256: %s",
                        outFile.getAbsolutePath(), d.bytes, d.bytes / ModelSpec.NAND_PAGE_PHYS,
                        NknsFrame.hexU32(d.crc32), d.sha256Hex);
                lastBackupSummary = summary;
                appendLog("INFO", "Phys NAND backup complete: " + outFile.getAbsolutePath());
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void runBackupNandLogicalOnly() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        final int pageLimit = effectiveNandPageLimit();
        runJob(t("mobile.backup.btn_nand_log"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String folderName = "NAND-LOGICAL-" + timestampTag();
                File outDir = new File(getDefaultBackupRoot(), folderName);
                if (!outDir.exists() && !outDir.mkdirs()) {
                    throw new IOException("Failed to create dir: " + outDir.getAbsolutePath());
                }
                File outFile = new File(outDir, "nand_logical.bin");
                NknsClient.StreamDigest d;
                try (OutputStream os = new BufferedOutputStream(new FileOutputStream(outFile), 65536)) {
                    d = client.backupNandLogical(os, 0, pageLimit, makeProgressBridge(), cancel);
                }
                if (safTreeUri != null) {
                    copyDirToSafTree(safTreeUri, folderName, new File[] { outFile });
                }
                lastExportFile = outFile;
                lastExportMime = "application/octet-stream";
                final String summary = String.format(Locale.US,
                        "Logical NISI NAND OK\nFile: %s\nSize: %d B (%d pages x 2048 B)\nCRC-32: %s\nSHA-256: %s",
                        outFile.getAbsolutePath(), d.bytes, d.bytes / ModelSpec.NAND_PAGE_MAIN,
                        NknsFrame.hexU32(d.crc32), d.sha256Hex);
                lastBackupSummary = summary;
                appendLog("INFO", "Logical NAND backup complete: " + outFile.getAbsolutePath());
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void runVerifyBootOnly() {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        runJob(t("mobile.backup.btn_verify_boot"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                NknsClient.BootVerifyInfo bv = client.norVerifyBoot();
                currentBoot = bv;
                final String summary = String.format(Locale.US,
                        "BootFW & Tail Verified\nBootFW CRC-32: %s\nBootFW SHA-256: %s\nTail CRC-32: %s",
                        NknsFrame.hexU32(bv.bootCrc32), bv.bootSha256Hex, NknsFrame.hexU32(bv.tailCrc32));
                lastBackupSummary = summary;
                appendLog("INFO", "NOR_VERIFY_BOOT: boot=" + NknsFrame.hexU32(bv.bootCrc32)
                        + " tail=" + NknsFrame.hexU32(bv.tailCrc32));
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void runCardBackupOnCamera(final int scopeMask, final String label) {
        if (client == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        final int norLimit = (int) effectiveNorLimit();
        final int nandLimit = effectiveNandPageLimit();
        runJob(label, JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                NknsClient.CardBackupResult res = client.cardBackup(scopeMask, norLimit, nandLimit);
                if (res.status != NknsFrame.STATUS_OK) {
                    throw new IOException("Camera SD backup failed: status=" + NknsFrame.statusName(res.status));
                }
                StringBuilder sb = new StringBuilder();
                sb.append("Camera SD Card Backup OK\n");
                sb.append(String.format(Locale.US, "BootFW CRC=%s | Tail CRC=%s\n",
                        NknsFrame.hexU32(res.bootCrc32), NknsFrame.hexU32(res.tailCrc32)));
                if ((res.scopeDone & NknsFrame.CARD_BACKUP_NAND_PHYS) != 0) {
                    sb.append(String.format(Locale.US, "NAND_PHY.BIN: %d pages | CRC=%s\n",
                            res.nandPhysPages, NknsFrame.hexU32(res.nandPhysCrc32)));
                }
                if ((res.scopeDone & NknsFrame.CARD_BACKUP_NAND_LOGICAL) != 0) {
                    sb.append(String.format(Locale.US, "NAND_LOG.BIN: %d pages | CRC=%s\n",
                            res.nandLogPages, NknsFrame.hexU32(res.nandLogCrc32)));
                }
                if ((res.scopeDone & NknsFrame.CARD_BACKUP_NOR) != 0) {
                    sb.append(String.format(Locale.US, "NOR_FULL.BIN: %d B | CRC=%s\n",
                            res.norBytes, NknsFrame.hexU32(res.norCrc32)));
                }
                sb.append("Log: NKNBKP.LOG written to camera FAT32 SD root");
                final String summary = sb.toString();
                lastBackupSummary = summary;
                appendLog("INFO", "Camera SD backup complete (scope=0x" + Integer.toHexString(res.scopeDone) + ")");
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        backupSummaryView.setText(summary);
                    }
                });
            }
        });
    }

    private void exportLastBackupArtifact() {
        if (lastExportFile == null || !lastExportFile.exists()) {
            toast(t("mobile.backup.empty"));
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(lastExportMime);
        intent.putExtra(Intent.EXTRA_TITLE, lastExportFile.getName());
        startActivityForResult(intent, REQ_EXPORT_DOC);
    }

    // ---- Recovery & Flash operations ----

    private void launchOpenDocument(int reqCode) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, reqCode);
    }

    private void confirmAndFlashEg() {
        if (client == null || currentHello == null) {
            toast(t("mobile.connect.disconnected_hint"));
            return;
        }
        if (pickedEgRaw == null || pickedEgValidation == null) {
            toast(t("mobile.flash.no_eg"));
            return;
        }
        final String targetModel = currentHello.modelName;
        final ModelSpec spec = ModelSpec.byDisc(currentHello.modelDisc);
        if (spec == null) {
            toast("Unknown body discriminator");
            return;
        }

        LinearLayout dlgBox = new LinearLayout(this);
        dlgBox.setOrientation(LinearLayout.VERTICAL);
        dlgBox.setPadding(dp(20), dp(12), dp(20), dp(8));

        TextView msg = new TextView(this);
        msg.setText(String.format(Locale.US,
                "Target: %s [%s] EG 0x%06X..0x%07X\n"
                        + "BootFW (0x000000..0x15FFFF) & Tail locked & CRC-verified.\n\n"
                        + "File: %s\nPayload: %d B\nSHA-256: %s\n\n%s",
                spec.name, currentHello.qualLabel,
                spec.norBootEnd(), spec.norEgEnd() - 1,
                pickedEgName, pickedEgValidation.payloadLength, pickedEgValidation.sha256Hex,
                t("gui.dialog.confirm_prompt")));
        msg.setTypeface(Typeface.MONOSPACE);
        msg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        dlgBox.addView(msg);

        final EditText confirmInput = new EditText(this);
        confirmInput.setHint(t("mobile.flash.dlg_hint"));
        confirmInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        dlgBox.addView(confirmInput);

        new AlertDialog.Builder(this)
                .setTitle(t("mobile.flash.dlg_title"))
                .setView(dlgBox)
                .setNegativeButton(t("mobile.flash.dlg_cancel"), null)
                .setPositiveButton(t("mobile.flash.dlg_confirm"), new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String typed = confirmInput.getText() != null ? confirmInput.getText().toString().trim() : "";
                        if (!"YES".equals(typed)) {
                            appendLog("WARN", "Flash aborted: YES required");
                            toast(t("gui.dialog.confirm_mismatch"));
                            return;
                        }
                        executeFlashEg(targetModel, pickedEgRaw);
                    }
                })
                .show();
    }

    private void executeFlashEg(final String modelName, final byte[] egRaw) {
        runJob(t("mobile.flash.btn_flash"), JobKind.FLASH_EG, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                NknsClient.FlashEgResult res = client.flashEg(modelName, egRaw, makeProgressBridge(), cancel);
                currentStatus = client.status();
                currentBoot = client.norVerifyBoot();
                final String report = String.format(Locale.US,
                        "EG Flash & Invariants Verified\n"
                                + "Model: %s | Units: %d | Payload: %d B\n"
                                + "EG SHA-256: %s\n"
                                + "BootFW CRC-32: %s -> %s (unchanged)\n"
                                + "Tail   CRC-32: %s -> %s (unchanged)",
                        res.modelName, res.unitsWritten, res.payloadBytes, res.egSha256Hex,
                        NknsFrame.hexU32(res.bootCrcBefore), NknsFrame.hexU32(res.bootCrcAfter),
                        NknsFrame.hexU32(res.tailCrcBefore), NknsFrame.hexU32(res.tailCrcAfter));
                lastFlashResultText = report;
                appendLog("INFO", "EG flash OK: units=" + res.unitsWritten
                        + " boot=" + NknsFrame.hexU32(res.bootCrcAfter));
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        flashResultView.setText(report);
                    }
                });
            }
        });
    }

    private String bundledSappAssetPath(ModelSpec spec) {
        return "sapp/nknboot-" + spec.name.toLowerCase(Locale.US) + "-SAPPLED.BIN";
    }

    private byte[] loadBundledSappBytes(ModelSpec spec) throws IOException {
        try (InputStream in = getAssets().open(bundledSappAssetPath(spec))) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private void launchSaveBundledSapp() {
        final String modelName = (String) offlineModelSpinner.getSelectedItem();
        final ModelSpec spec = ModelSpec.byName(modelName);
        if (spec == null) {
            toast("Invalid model");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, "SAPPLED.BIN");
        startActivityForResult(intent, REQ_SAVE_BUNDLED_SAPP);
    }

    private void promptAndSaveNknbkp() {
        final String[] scopes = new String[] { "NAND", "NAND_PHYS", "NAND_LOGICAL", "NOR", "ALL" };
        new AlertDialog.Builder(this)
                .setTitle(t("mobile.cardpack.btn_write_nknbkp"))
                .setItems(scopes, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        pendingNknbkpScope = scopes[which];
                        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        intent.setType("text/plain");
                        intent.putExtra(Intent.EXTRA_TITLE, "NKNBKP.TXT");
                        startActivityForResult(intent, REQ_SAVE_NKNBKP);
                    }
                })
                .setNegativeButton(t("mobile.common.cancel"), null)
                .show();
    }

    private void saveNknbkpToUri(final Uri uri) {
        final String modelName = (String) offlineModelSpinner.getSelectedItem();
        final String scope = pendingNknbkpScope;
        runJob(t("mobile.cardpack.btn_write_nknbkp"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String txt = ModelSpec.buildAutoBackupTrigger(modelName, scope, 0, 0, true);
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) {
                        throw new IOException("Failed to open output stream");
                    }
                    out.write(txt.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                }
                final String report = "NKNBKP.TXT Saved (Zero-USB Auto Backup)\n"
                        + "Place on FAT32 SD card root alongside SAPPLED.BIN:\n\n" + txt;
                lastOfflineResultText = report;
                appendLog("INFO", "Saved NKNBKP.TXT (model=" + modelName + " scope=" + scope + ")");
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        offlineResultView.setText(report);
                    }
                });
            }
        });
    }

    private void promptAndSaveCustomSapp() {
        final String[] profiles = new String[] { "generic-cfb", "generic-cfb-lo", "generic-sd" };
        final String[] labels = new String[] {
                "generic-cfb (0x840200000, Read-Only)",
                "generic-cfb-lo (0x800200000, Read-Only)",
                "generic-sd (0x840200000, Read-Only)"
        };
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(18), dp(10), dp(18), dp(6));

        final Spinner profSpin = new Spinner(this);
        ArrayAdapter<String> pa = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, labels);
        pa.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        profSpin.setAdapter(pa);
        box.addView(profSpin);

        final EditText discEdit = new EditText(this);
        discEdit.setHint("Discriminator hex (0x01..0xFF), e.g. 0x08");
        discEdit.setText(String.format(Locale.US, "0x%02x", pendingCustomDisc));
        box.addView(discEdit);

        new AlertDialog.Builder(this)
                .setTitle(t("mobile.cardpack.btn_save_custom"))
                .setView(box)
                .setNegativeButton(t("mobile.common.cancel"), null)
                .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String raw = discEdit.getText() != null ? discEdit.getText().toString().trim() : "";
                        if (raw.toLowerCase(Locale.US).startsWith("0x")) {
                            raw = raw.substring(2);
                        }
                        int parsed;
                        try {
                            parsed = Integer.parseInt(raw, 16);
                        } catch (NumberFormatException e) {
                            toast("Invalid hex discriminator (0x01..0xFF)");
                            return;
                        }
                        if (parsed < 0x01 || parsed > 0xFF) {
                            toast("Discriminator must be 0x01..0xFF");
                            return;
                        }
                        pendingCustomProfile = profiles[Math.max(0, profSpin.getSelectedItemPosition())];
                        pendingCustomDisc = parsed;
                        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        intent.setType("application/octet-stream");
                        intent.putExtra(Intent.EXTRA_TITLE, "SAPPLED.BIN");
                        startActivityForResult(intent, REQ_SAVE_CUSTOM_SAPP);
                    }
                })
                .show();
    }

    private void saveCustomSappToUri(final Uri uri) {
        final String prof = pendingCustomProfile;
        final int disc = pendingCustomDisc;
        runJob(t("mobile.cardpack.btn_save_custom"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                byte[] tmpl;
                try (InputStream in = getAssets().open("sapp/nknboot-" + prof + "-SAPPLED.BIN")) {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        bos.write(buf, 0, n);
                    }
                    tmpl = bos.toByteArray();
                }
                byte[] patched = ModelSpec.patchCustomSapp(tmpl, disc);
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) {
                        throw new IOException("Failed to open output stream");
                    }
                    out.write(patched);
                    out.flush();
                }
                final String report = String.format(Locale.US,
                        "Custom Read-Only SAPP Saved\nProfile: %s | Disc: 0x%02X\nFile: SAPPLED.BIN (%d B, 4K aligned)\nNOR writes locked out (read-only safe).",
                        prof, disc, patched.length);
                lastOfflineResultText = report;
                appendLog("INFO", String.format(Locale.US, "Saved custom SAPP (%s disc=0x%02X, %d B)", prof, disc, patched.length));
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        offlineResultView.setText(report);
                    }
                });
            }
        });
    }

    private void saveBundledSappToUri(final Uri uri) {
        final String modelName = (String) offlineModelSpinner.getSelectedItem();
        final ModelSpec spec = ModelSpec.byName(modelName);
        if (spec == null) {
            toast("Invalid model");
            return;
        }
        runJob(t("mobile.cardpack.btn_save_sapp"), JobKind.NONE, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                byte[] payload = loadBundledSappBytes(spec);
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) {
                        throw new IOException("Failed to open output stream");
                    }
                    out.write(payload);
                    out.flush();
                }
                final String report = String.format(Locale.US,
                        "Bundled SAPP Saved\nModel: %s\nFile: SAPPLED.BIN (%d B)\nSlot: %s | Chord: %s",
                        spec.name, payload.length, spec.cardSlot, spec.entryChord);
                lastOfflineResultText = report;
                appendLog("INFO", "Saved bundled SAPP for " + spec.name + " (" + payload.length + " B)");
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        offlineResultView.setText(report);
                    }
                });
            }
        });
    }

    private void generateOfflineRecoveryPackage(final Uri uri) {
        final String modelName = (String) offlineModelSpinner.getSelectedItem();
        final ModelSpec spec = ModelSpec.byName(modelName);
        if (spec == null) {
            toast("Invalid model");
            return;
        }
        runJob(t("mobile.tab.cardpack"), JobKind.OFFLINE_PACK, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                String srcName = queryDisplayName(uri);
                byte[] raw = readBoundedUriBytes(uri, ModelSpec.NOR_TOTAL_BYTES - 1);
                ModelSpec.ImageValidationResult val = ModelSpec.validateEG(spec, raw);
                String manifestTxt = ModelSpec.buildOfflineManifest(spec, "EG_STOCK.BIN", val.sha256Hex);

                String folderName = spec.name + "-OFFLINE-" + timestampTag();
                File outDir = new File(getDefaultOfflineRoot(), folderName);
                if (!outDir.exists() && !outDir.mkdirs()) {
                    throw new IOException("Failed to create dir: " + outDir.getAbsolutePath());
                }
                File egFile = new File(outDir, "EG_STOCK.BIN");
                File recFile = new File(outDir, "NKNREC.TXT");
                File sappFile = new File(outDir, "SAPPLED.BIN");
                try (FileOutputStream fos = new FileOutputStream(egFile)) {
                    fos.write(val.payload);
                }
                try (FileOutputStream fos = new FileOutputStream(recFile)) {
                    fos.write(manifestTxt.getBytes(StandardCharsets.US_ASCII));
                }
                boolean bundledSappWritten = false;
                try {
                    byte[] sappBytes = loadBundledSappBytes(spec);
                    try (FileOutputStream fos = new FileOutputStream(sappFile)) {
                        fos.write(sappBytes);
                    }
                    bundledSappWritten = true;
                } catch (IOException ignored) {
                }

                String safNote = "";
                if (safTreeUri != null) {
                    File[] toCopy = bundledSappWritten
                            ? new File[] { sappFile, egFile, recFile }
                            : new File[] { egFile, recFile };
                    copyDirToSafTree(safTreeUri, folderName, toCopy);
                    safNote = "\nSAF Sync: " + folderName;
                }
                lastExportFile = recFile;
                lastExportMime = "text/plain";

                final String report = String.format(Locale.US,
                        "Offline Pack Ready\nSource: %s\nDir: %s%s\n"
                                + "SAPPLED.BIN: %s\n"
                                + "EG_STOCK.BIN: %d B%s\n\n"
                                + "---- NKNREC.TXT ----\n%s"
                                + "--------------------\n"
                                + "Slot: %s | Chord: %s",
                        srcName, outDir.getAbsolutePath(), safNote,
                        bundledSappWritten ? ("bundled (" + sappFile.length() + " B)") : "not bundled",
                        val.payloadLength, val.trailerStripped ? " (CRC-16 stripped)" : "",
                        manifestTxt, spec.cardSlot, spec.entryChord);
                lastOfflineResultText = report;
                appendLog("INFO", "Offline pack built: " + outDir.getAbsolutePath());
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        offlineResultView.setText(report);
                    }
                });
            }
        });
    }

    // ---- Activity results (SAF) ----

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        final Uri uri = data.getData();

        if (requestCode == REQ_PICK_SAF_TREE) {
            try {
                int takeFlags = data.getFlags()
                        & (Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
                getContentResolver().takePersistableUriPermission(uri, takeFlags);
            } catch (SecurityException ignored) {
            }
            safTreeUri = uri;
            appendLog("INFO", "SAF sync folder set: " + uri.toString());
            refreshAllUiStates();
        } else if (requestCode == REQ_EXPORT_DOC) {
            final File src = lastExportFile;
            if (src == null || !src.exists()) {
                toast("Source file missing");
                return;
            }
            runJob(t("mobile.backup.btn_export_last"), JobKind.NONE, new JobBody() {
                @Override
                public void run(AtomicBoolean cancel) throws Exception {
                    try (InputStream in = new FileInputStream(src);
                         OutputStream out = getContentResolver().openOutputStream(uri)) {
                        if (out == null) {
                            throw new IOException("Failed to open export stream");
                        }
                        copyStream(in, out);
                    }
                    appendLog("INFO", "Exported via SAF: " + src.getName());
                }
            });
        } else if (requestCode == REQ_PICK_EG_FLASH) {
            loadAndValidateEgForFlash(uri);
        } else if (requestCode == REQ_PICK_EG_OFFLINE) {
            generateOfflineRecoveryPackage(uri);
        } else if (requestCode == REQ_SAVE_BUNDLED_SAPP) {
            saveBundledSappToUri(uri);
        } else if (requestCode == REQ_SAVE_NKNBKP) {
            saveNknbkpToUri(uri);
        } else if (requestCode == REQ_SAVE_CUSTOM_SAPP) {
            saveCustomSappToUri(uri);
        }
    }

    private void loadAndValidateEgForFlash(final Uri uri) {
        runJob(t("mobile.flash.btn_pick_saf"), JobKind.VALIDATE_EG, new JobBody() {
            @Override
            public void run(AtomicBoolean cancel) throws Exception {
                ModelSpec spec = (currentHello != null && ModelSpec.byDisc(currentHello.modelDisc) != null)
                        ? ModelSpec.byDisc(currentHello.modelDisc)
                        : ModelSpec.Z8;
                String name = queryDisplayName(uri);
                byte[] raw = readBoundedUriBytes(uri, ModelSpec.NOR_TOTAL_BYTES - 1);
                ModelSpec.ImageValidationResult val = ModelSpec.validateEG(spec, raw);

                pickedEgName = name;
                pickedEgRaw = raw;
                pickedEgValidation = val;

                final String txt = "VALID: " + name + "\n" + val.formatSummary();
                lastEgValidationText = txt;
                appendLog("INFO", "EG pre-check OK: " + name + " (" + val.payloadLength + " B, sha256=" + val.sha256Hex + ")");
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        egValidationView.setText(txt);
                    }
                });
            }
        });
    }

    private byte[] readBoundedUriBytes(Uri uri, int maxBytes) throws IOException {
        ContentResolver cr = getContentResolver();
        try (InputStream in = cr.openInputStream(uri)) {
            if (in == null) {
                throw new IOException("Unable to read selected file");
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[32768];
            int total = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                total += n;
                if (total > maxBytes) {
                    throw new IllegalArgumentException("File exceeds limit (" + maxBytes + " B)");
                }
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[] { OpenableColumns.DISPLAY_NAME },
                null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) {
                    String s = c.getString(idx);
                    if (!TextUtils.isEmpty(s)) {
                        return s;
                    }
                }
            }
        } catch (RuntimeException ignored) {
        }
        return uri.getLastPathSegment() != null ? uri.getLastPathSegment() : "selected.bin";
    }

    private void copyDirToSafTree(Uri treeUri, String subDirName, File[] files) throws IOException {
        ContentResolver cr = getContentResolver();
        Uri rootDoc = DocumentsContract.buildDocumentUriUsingTree(
                treeUri, DocumentsContract.getTreeDocumentId(treeUri));
        Uri subDir = DocumentsContract.createDocument(
                cr, rootDoc, DocumentsContract.Document.MIME_TYPE_DIR, subDirName);
        if (subDir == null) {
            throw new IOException("Failed to create SAF subdir: " + subDirName);
        }
        for (File f : files) {
            if (f == null || !f.exists()) {
                continue;
            }
            String mime = f.getName().endsWith(".json") ? "application/json"
                    : (f.getName().endsWith(".txt") || f.getName().endsWith(".TXT")
                            ? "text/plain" : "application/octet-stream");
            Uri dst = DocumentsContract.createDocument(cr, subDir, mime, f.getName());
            if (dst == null) {
                throw new IOException("Failed to create SAF file: " + f.getName());
            }
            try (InputStream in = new FileInputStream(f);
                 OutputStream out = cr.openOutputStream(dst)) {
                if (out == null) {
                    throw new IOException("Failed to write SAF file: " + f.getName());
                }
                copyStream(in, out);
            }
        }
    }

    private static void copyStream(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
        }
        out.flush();
    }

    // ---- Background job runner ----

    private interface JobBody {
        void run(AtomicBoolean cancel) throws Exception;
    }

    private void runJob(final String title, final JobKind kind, final JobBody body) {
        if (jobRunning) {
            toast("Job already running");
            return;
        }
        jobRunning = true;
        jobCancel = new AtomicBoolean(false);
        jobStartNs = System.nanoTime();

        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        progressStrip.setVisibility(View.VISIBLE);
        progressPhaseText.setText(title);
        progressBar.setIndeterminate(true);
        progressStatsText.setText(t("mobile.common.preparing"));
        cancelJobBtn.setEnabled(true);
        setBusyControlsEnabled(false);

        worker.execute(new Runnable() {
            @Override
            public void run() {
                Exception error = null;
                try {
                    body.run(jobCancel);
                } catch (Exception e) {
                    error = e;
                }
                final Exception finalErr = error;
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        jobRunning = false;
                        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                        progressStrip.setVisibility(View.GONE);
                        setBusyControlsEnabled(true);
                        if (finalErr != null) {
                            String msg = finalErr.getMessage() != null
                                    ? finalErr.getMessage() : finalErr.getClass().getSimpleName();
                            appendLog("ERR", title + ": " + msg);
                            String failLine = tr("mobile.common.failed_fmt", "err", msg);
                            if (kind == JobKind.VALIDATE_EG) {
                                pickedEgRaw = null;
                                pickedEgValidation = null;
                                lastEgValidationText = failLine;
                                egValidationView.setText(failLine);
                            } else if (kind == JobKind.FLASH_EG) {
                                lastFlashResultText = failLine;
                                flashResultView.setText(failLine);
                            } else if (kind == JobKind.OFFLINE_PACK) {
                                lastOfflineResultText = failLine;
                                offlineResultView.setText(failLine);
                            }
                            toast(failLine);
                        } else {
                            toast(tr("mobile.common.done_fmt", "title", title));
                        }
                        refreshAllUiStates();
                    }
                });
            }
        });
    }

    private NknsClient.ProgressListener makeProgressBridge() {
        return new NknsClient.ProgressListener() {
            private long lastUiMs = 0L;

            @Override
            public void onProgress(final String phase, final long doneBytes, final long totalBytes, final String detail) {
                long nowMs = System.currentTimeMillis();
                if (doneBytes < totalBytes && (nowMs - lastUiMs) < 80L) {
                    return;
                }
                lastUiMs = nowMs;
                final double elapsedSec = Math.max(0.001, (System.nanoTime() - jobStartNs) / 1_000_000_000.0);
                final double mbPerSec = (doneBytes / (1024.0 * 1024.0)) / elapsedSec;
                final long etaSec = (doneBytes > 0 && totalBytes > doneBytes && mbPerSec > 0.0001)
                        ? Math.round(((totalBytes - doneBytes) / (1024.0 * 1024.0)) / mbPerSec)
                        : 0L;

                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        progressPhaseText.setText(phase + " - " + detail);
                        if (totalBytes > 0) {
                            progressBar.setIndeterminate(false);
                            int permille = (int) Math.min(1000L, (doneBytes * 1000L) / totalBytes);
                            progressBar.setProgress(permille);
                            double pct = (doneBytes * 100.0) / totalBytes;
                            progressStatsText.setText(String.format(Locale.US,
                                    "%.1f%% | %.2f / %.2f MiB | %.2f MB/s | ETA %ds",
                                    pct,
                                    doneBytes / (1024.0 * 1024.0),
                                    totalBytes / (1024.0 * 1024.0),
                                    mbPerSec,
                                    etaSec));
                        } else {
                            progressBar.setIndeterminate(true);
                            progressStatsText.setText(detail);
                        }
                    }
                });
            }
        };
    }

    private void setBusyControlsEnabled(boolean enabled) {
        for (Button b : busyManagedButtons) {
            b.setEnabled(enabled);
            b.setAlpha(enabled ? 1.0f : 0.45f);
        }
    }

    private void refreshAllUiStates() {
        if (cameraPanel != null) {
            cameraPanel.refreshCliStatus();
        }
        StringBuilder dirSb = new StringBuilder();
        dirSb.append("Dir: ").append(getDefaultBackupRoot().getAbsolutePath());
        if (safTreeUri != null) {
            dirSb.append("\nSAF: ").append(safTreeUri.toString());
        }
        backupDirText.setText(dirSb.toString());

        simQuickCheck.setVisibility(connectedIsSim ? View.VISIBLE : View.GONE);
        exportLastBtn.setEnabled(!jobRunning && lastExportFile != null && lastExportFile.exists());
        flashEgBtn.setEnabled(!jobRunning && client != null && pickedEgValidation != null);

        if (client == null || currentHello == null) {
            headerStatusPill.setText(t("mobile.status.disconnected"));
            headerStatusPill.setBackground(roundedBox(COL_BTN_DARK, COL_BORDER, 6));
            telemetryView.setText(t("mobile.connect.disconnected_hint"));
            return;
        }

        String pill = (connectedIsSim ? "SIM " : "USB ") + currentHello.modelName + " [" + currentHello.qualLabel + "]";
        headerStatusPill.setText(pill);
        int badgeCol = currentHello.qualLevel == 2 ? COL_GREEN : COL_AMBER;
        headerStatusPill.setBackground(roundedBox(badgeCol, badgeCol, 6));

        StringBuilder tb = new StringBuilder();
        tb.append(String.format(Locale.US, "Model: %s (0x%02X) | Qual: %s\n",
                currentHello.modelName, currentHello.modelDisc, currentHello.qualLabel));
        tb.append("Build: ").append(currentHello.buildTag).append('\n');
        tb.append("Link:  ").append(client.describeTransport()).append('\n');
        tb.append(String.format(Locale.US, "NOR:   %d MiB (%d KiB unit)\n",
                currentHello.norSize / (1024 * 1024), currentHello.norUnit / 1024));
        tb.append(String.format(Locale.US, "  Boot 0x000000..0x%06X | EG 0x%06X..0x%07X\n",
                currentHello.norBootEnd - 1, currentHello.norBootEnd, currentHello.norEgEnd - 1));
        if (currentBoot != null) {
            tb.append("BootFW CRC-32: ").append(NknsFrame.hexU32(currentBoot.bootCrc32)).append('\n');
            tb.append("Tail   CRC-32: ").append(NknsFrame.hexU32(currentBoot.tailCrc32)).append('\n');
        }
        if (currentStatus != null) {
            tb.append(String.format(Locale.US, "Ops:   erases=%d programs=%d last_err=%s\n",
                    currentStatus.norErases, currentStatus.norPrograms,
                    NknsFrame.statusName(currentStatus.lastErr)));
        }
        if (currentNand != null) {
            tb.append(String.format(Locale.US, "NAND:  %s | blk=%d | log=%d | sb=%d | %s\n",
                    currentNand.mounted ? "MOUNTED" : "UNMOUNTED",
                    currentNand.totalBlocks, currentNand.logicalPages,
                    currentNand.sbSeq, currentNand.nisiMagic));
        }
        if (currentCard != null) {
            tb.append(String.format(Locale.US, "Card:  %s | LBA=%d | %s",
                    currentCard.ready ? "READY" : "NO",
                    currentCard.partLba, currentCard.fsName()));
        }
        telemetryView.setText(tb.toString());
    }

    private void appendLog(final String level, final String message) {
        final String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        final String line = "[" + ts + "] [" + level + "] " + message + "\n";
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                logBuffer.append(line);
                if (logBuffer.length() > 120_000) {
                    logBuffer.delete(0, 30_000);
                }
                if (logTextView != null) {
                    logTextView.setText(logBuffer.toString());
                    if (logScrollView != null) {
                        logScrollView.post(new Runnable() {
                            @Override
                            public void run() {
                                logScrollView.fullScroll(View.FOCUS_DOWN);
                            }
                        });
                    }
                }
            }
        });
    }

    private static String formatUsbId(UsbDevice dev) {
        if (dev == null) {
            return "unknown";
        }
        return String.format(Locale.US, "%04X:%04X (%s)",
                dev.getVendorId(), dev.getProductId(),
                dev.getProductName() != null ? dev.getProductName() : dev.getDeviceName());
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    /**
     * Exact official 4-layer NijiN brand square mark rendered directly on Canvas
     * from assets/icon/nijin-icon-transparent.svg geometry and 8-color palette.
     */
    private static final class NijiNMarkView extends View {
        private static final int[] BASE_COLORS = new int[] {
                0xFF68BE8D, 0xFFDE6FA1, 0xFF03A9F4, 0xFFFFF700
        };
        private static final int[] ACCENT_COLORS = new int[] {
                0xFFE64646, 0xFF747A82, 0xFF243A5E, 0xFFF0B6DE
        };

        private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path[] layers = new Path[4];
        private final Path accentBand = new Path();

        NijiNMarkView(Context context) {
            super(context);
            strokePaint.setStyle(Paint.Style.STROKE);
            strokePaint.setStrokeWidth(32f);
            strokePaint.setStrokeCap(Paint.Cap.SQUARE);
            strokePaint.setStrokeJoin(Paint.Join.MITER);
            strokePaint.setStrokeMiter(4f);

            Path p1 = new Path();
            p1.moveTo(56f, 472f);
            p1.lineTo(56f, 56f);
            p1.lineTo(472f, 56f);
            layers[0] = p1;

            Path p2 = new Path();
            p2.moveTo(132f, 472f);
            p2.lineTo(178.48777f, 178.48777f);
            p2.lineTo(472f, 132f);
            layers[1] = p2;

            Path p3 = new Path();
            p3.moveTo(214f, 472f);
            p3.lineTo(268.521815f, 268.521815f);
            p3.lineTo(472f, 214f);
            layers[2] = p3;

            Path p4 = new Path();
            p4.arcTo(new RectF(296f, 296f, 648f, 648f), 180f, 90f, true);
            layers[3] = p4;

            accentBand.moveTo(477.709153f, 457.053242f);
            accentBand.lineTo(-316.337352f, 153.754466f);
            accentBand.lineTo(-327.755659f, 183.647981f);
            accentBand.lineTo(466.290847f, 486.946758f);
            accentBand.close();
        }

        private void drawLayers(Canvas canvas, int[] colors) {
            for (int i = 0; i < layers.length; i++) {
                strokePaint.setColor(colors[i]);
                canvas.drawPath(layers[i], strokePaint);
            }
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            int w = getWidth();
            int h = getHeight();
            int size = Math.min(w, h);
            if (size <= 0) {
                return;
            }
            float ox = (w - size) * 0.5f;
            float oy = (h - size) * 0.5f;
            float scale = size / 512f;

            canvas.save();
            canvas.translate(ox, oy);
            canvas.scale(scale, scale);
            canvas.translate(38.4f, 38.4f);
            canvas.scale(0.85f, 0.85f);
            canvas.clipRect(0f, 0f, 472f, 472f);

            drawLayers(canvas, BASE_COLORS);

            canvas.save();
            canvas.clipPath(accentBand);
            drawLayers(canvas, ACCENT_COLORS);
            canvas.restore();

            canvas.restore();
        }
    }
}
