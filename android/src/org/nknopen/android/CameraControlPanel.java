// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android;

import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Environment;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import org.nknopen.android.proto.Z8CamController;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Native Android Live Camera (nknopen z8 cam) control tab:
 * - Transport / PTP-IP / Host Mode / CLI availability badge
 * - Shoulder-LCD monospace telemetry readout (Mode / Shutter / Aperture / ISO / EV / Drive / AF / VR / Lens VR / Synchro VR)
 * - LiveView JPEG frame preview (BitmapFactory.decodeFile) with 0x9428 AF/Subject overlay boxes
 * - AF Drive, Single Shot, and Continuous Burst controls
 * - Quick Settings Apply (VR, AF Mode, Drive, Subject, Exposure, AF Area)
 *
 * Uses existing gui.tab.cam and gui.cam.* locale keys. Zero color emojis.
 */
final class CameraControlPanel {

    interface ThrowingWork {
        void run() throws Exception;
    }

    interface Host {
        Context getContext();
        String t(String key);
        String currentLocale();
        void appendLog(String level, String message);
        void toast(String message);
        void runCameraJob(String title, ThrowingWork work);
        void postMain(Runnable r);
    }

    private static final int COL_SURFACE = 0xFF141C26;
    private static final int COL_SURFACE_ALT = 0xFF1B2533;
    private static final int COL_LV_BG = 0xFF0E1319;
    private static final int COL_BORDER = 0xFF263547;
    private static final int COL_TEXT = 0xFFE6EDF3;
    private static final int COL_MUTED = 0xFF8B9BB0;
    private static final int COL_ACCENT = 0xFF2F9BFF;
    private static final int COL_GREEN = 0xFF2EA043;
    private static final int COL_AMBER = 0xFFD29922;
    private static final int COL_RED = 0xFFDA3633;
    private static final int COL_BTN_DARK = 0xFF1F2B3A;

    private static final String CACHE_LV_JPG = "nknopen-lv-frame.jpg";
    private static final String CACHE_LV_META = "nknopen-lv-meta.json";

    private final Host host;
    private final Z8CamController.SimCameraState simState = new Z8CamController.SimCameraState();

    // Persistent state preserved across runtime language switches
    private int transportIdx = 0; // 0=ptpip, 1=usb, 2=sim
    private String ptpipAddr = Z8CamController.DEFAULT_PTPIP_ADDR;
    private boolean hostMode = false;
    private boolean liveViewStarted = false;

    private int mediaIdx = 0; // 0=card, 1=sdram
    private boolean afBeforeShot = false;
    private int burstDriveIdx = 1; // default CH
    private String burstDurationText = String.valueOf(Z8CamController.DEFAULT_BURST_DURATION_MS);
    private boolean burstUseGrip = false;

    // Quick Settings indices (0 = "(Keep)")
    private int vrIdx = 0;
    private int afModeIdx = 0;
    private int driveIdx = 0;
    private int subjectIdx = 0;
    private int modeIdx = 0;
    private int isoIdx = 0;
    private int shutterIdx = 0;
    private int apertureIdx = 0;
    private int afAreaIdx = 0;

    private Z8CamController.CameraStatus lastStatus = null;
    private Z8CamController.LiveViewMeta lastLvMeta = null;
    private Bitmap lastLvBitmap = null;
    private String lastLvMetaLine = null;

    // Region (JP <-> CN only) persistent state
    private int regionDestIdx = 0; // 0=JP, 1=CN
    private boolean regionMatchWireless = false;
    private Z8CamController.RegionStatus lastRegionStatus = null;
    private Z8CamController.UsbPrioStatus lastUsbPrioStatus = null;
    private TextView usbPrioReadoutView;

    // Live view references (rebuilt on language switch)
    private TextView cliBadgeView;
    private LinearLayout ptpipRow;
    private EditText ptpipEdit;
    private TextView lcdMode;
    private TextView lcdShutter;
    private TextView lcdAperture;
    private TextView lcdIso;
    private TextView lcdEv;
    private TextView lcdDrive;
    private TextView lcdVr;
    private TextView lcdLensVr;
    private TextView lcdAf;
    private TextView lcdSynchroVr;
    private LiveViewCanvasView lvImageView;
    private TextView lvMetaView;

    private Spinner vrSpinner;
    private Spinner afModeSpinner;
    private Spinner driveSpinner;
    private Spinner subjectSpinner;
    private Spinner modeSpinner;
    private Spinner isoSpinner;
    private Spinner shutterSpinner;
    private Spinner apertureSpinner;
    private Spinner afAreaSpinner;
    private TextView regionReadoutView;

    CameraControlPanel(Host host) {
        this.host = host;
    }

    View buildView(List<Button> busyManagedButtons) {
        Context ctx = host.getContext();
        LinearLayout page = new LinearLayout(ctx);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(12), dp(12), dp(12), dp(18));

        // 1. Transport, Host Mode, CLI status pill
        LinearLayout topRow = new LinearLayout(ctx);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView transLbl = makeMutedLabel(t("gui.ptp.lbl_transport"));
        transLbl.setPadding(0, 0, dp(6), 0);
        topRow.addView(transLbl);

        List<String> transTitles = optionTitles(Z8CamController.TRANSPORTS);
        Spinner transSpinner = makeStyledSpinner(transTitles, transportIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                transportIdx = pos;
                updateTransportUi();
            }
        });
        LinearLayout.LayoutParams tsLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tsLp.setMargins(0, 0, dp(8), 0);
        transSpinner.setLayoutParams(tsLp);
        topRow.addView(transSpinner);

        final CheckBox hostModeChk = new CheckBox(ctx);
        hostModeChk.setText(t("gui.cam.chk_host_mode"));
        hostModeChk.setTextColor(COL_TEXT);
        hostModeChk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hostModeChk.setChecked(hostMode);
        hostModeChk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hostMode = hostModeChk.isChecked();
            }
        });
        LinearLayout.LayoutParams hmLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hmLp.setMargins(0, 0, dp(8), 0);
        hostModeChk.setLayoutParams(hmLp);
        topRow.addView(hostModeChk);

        cliBadgeView = new TextView(ctx);
        cliBadgeView.setTextColor(COL_TEXT);
        cliBadgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        cliBadgeView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        cliBadgeView.setPadding(dp(8), dp(4), dp(8), dp(4));
        topRow.addView(cliBadgeView);
        page.addView(topRow);

        // PTP/IP address row (shown only when transport=ptpip)
        ptpipRow = new LinearLayout(ctx);
        ptpipRow.setOrientation(LinearLayout.HORIZONTAL);
        ptpipRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams prLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        prLp.setMargins(0, dp(6), 0, 0);
        ptpipRow.setLayoutParams(prLp);

        TextView addrLbl = makeMutedLabel(t("gui.ptp.lbl_ptpip_addr"));
        addrLbl.setPadding(0, 0, dp(8), 0);
        ptpipRow.addView(addrLbl);

        ptpipEdit = new EditText(ctx);
        ptpipEdit.setText(ptpipAddr);
        ptpipEdit.setHint(Z8CamController.DEFAULT_PTPIP_ADDR);
        ptpipEdit.setHintTextColor(COL_MUTED);
        ptpipEdit.setTextColor(COL_TEXT);
        ptpipEdit.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        ptpipEdit.setTypeface(Typeface.MONOSPACE);
        ptpipEdit.setSingleLine(true);
        ptpipEdit.setBackground(roundedBox(COL_SURFACE_ALT, COL_BORDER, 6));
        ptpipEdit.setPadding(dp(10), dp(7), dp(10), dp(7));
        ptpipEdit.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ptpipEdit.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                ptpipAddr = s != null ? s.toString().trim() : "";
            }
        });
        ptpipRow.addView(ptpipEdit);
        page.addView(ptpipRow);

        Button refreshBtn = makeActionButton(t("gui.cam.btn_refresh"), COL_ACCENT, busyManagedButtons);
        LinearLayout.LayoutParams refLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        refLp.setMargins(0, dp(8), 0, dp(8));
        refreshBtn.setLayoutParams(refLp);
        refreshBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onRefreshStatus();
            }
        });
        page.addView(refreshBtn);

        // 2. Shoulder-LCD Telemetry Card (10 Z8 readouts in 3 crisp rows)
        page.addView(buildShoulderLcdCard());
        page.addView(makeHairline());

        // 3. LiveView Canvas & Controls
        page.addView(makeSectionHeader(t("gui.cam.sec_liveview")));

        lvImageView = new LiveViewCanvasView(ctx);
        lvImageView.setPlaceholderText(t("gui.cam.lv_placeholder"));
        LinearLayout.LayoutParams lvLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(210));
        lvLp.setMargins(0, dp(4), 0, dp(4));
        lvImageView.setLayoutParams(lvLp);
        if (lastLvBitmap != null && !lastLvBitmap.isRecycled()) {
            lvImageView.setImageBitmap(lastLvBitmap);
            lvImageView.setOverlayMeta(lastLvMeta);
        }
        page.addView(lvImageView);

        lvMetaView = new TextView(ctx);
        lvMetaView.setText(lastLvMetaLine != null ? lastLvMetaLine : "LiveView: --");
        lvMetaView.setTextColor(COL_MUTED);
        lvMetaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        lvMetaView.setTypeface(Typeface.MONOSPACE);
        lvMetaView.setPadding(dp(2), dp(2), dp(2), dp(6));
        page.addView(lvMetaView);

        LinearLayout lvBtnRow = new LinearLayout(ctx);
        lvBtnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button lvGrabBtn = makeRowButton(t("gui.cam.btn_lv_grab"), COL_ACCENT, 0, dp(4), busyManagedButtons);
        lvGrabBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onGrabLiveViewFrame();
            }
        });
        Button lvStartBtn = makeRowButton(t("gui.cam.btn_lv_start"), COL_BTN_DARK, dp(2), dp(2), busyManagedButtons);
        lvStartBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onStartLiveView();
            }
        });
        Button lvStopBtn = makeRowButton(t("gui.cam.btn_lv_stop"), COL_BTN_DARK, dp(4), 0, busyManagedButtons);
        lvStopBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onStopLiveView();
            }
        });
        lvBtnRow.addView(lvGrabBtn);
        lvBtnRow.addView(lvStartBtn);
        lvBtnRow.addView(lvStopBtn);
        page.addView(lvBtnRow);

        page.addView(makeHairline());

        // 4. Shoot & Burst
        page.addView(makeSectionHeader(t("gui.cam.sec_shoot")));

        LinearLayout mediaRow = new LinearLayout(ctx);
        mediaRow.setOrientation(LinearLayout.HORIZONTAL);
        mediaRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams mrLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        mrLp.setMargins(0, dp(4), 0, dp(4));
        mediaRow.setLayoutParams(mrLp);

        TextView mediaLbl = makeMutedLabel(t("gui.cam.lbl_media"));
        mediaLbl.setPadding(0, 0, dp(8), 0);
        mediaRow.addView(mediaLbl);

        List<String> mediaLabels = new ArrayList<>();
        mediaLabels.add(t("gui.cam.media_card"));
        mediaLabels.add(t("gui.cam.media_sdram"));
        Spinner mediaSpinner = makeStyledSpinner(mediaLabels, mediaIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                mediaIdx = pos;
            }
        });
        LinearLayout.LayoutParams msLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        msLp.setMargins(0, 0, dp(10), 0);
        mediaSpinner.setLayoutParams(msLp);
        mediaRow.addView(mediaSpinner);

        final CheckBox afChk = new CheckBox(ctx);
        afChk.setText(t("gui.cam.chk_af_before_shot"));
        afChk.setTextColor(COL_TEXT);
        afChk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        afChk.setChecked(afBeforeShot);
        afChk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                afBeforeShot = afChk.isChecked();
            }
        });
        mediaRow.addView(afChk);
        page.addView(mediaRow);

        LinearLayout shootRow = new LinearLayout(ctx);
        shootRow.setOrientation(LinearLayout.HORIZONTAL);
        Button afDriveBtn = makeRowButton(t("gui.cam.btn_af_drive"), COL_BTN_DARK, 0, dp(4), busyManagedButtons);
        afDriveBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onAfDrive();
            }
        });
        Button singleShotBtn = makeRowButton(t("gui.cam.btn_shoot"), COL_GREEN, dp(4), 0, busyManagedButtons);
        singleShotBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onSingleShot();
            }
        });
        shootRow.addView(afDriveBtn);
        shootRow.addView(singleShotBtn);
        page.addView(shootRow);

        LinearLayout burstCfgRow = new LinearLayout(ctx);
        burstCfgRow.setOrientation(LinearLayout.HORIZONTAL);
        burstCfgRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams bcLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bcLp.setMargins(0, dp(8), 0, dp(4));
        burstCfgRow.setLayoutParams(bcLp);

        TextView burstLbl = makeMutedLabel(t("gui.cam.lbl_burst"));
        burstLbl.setPadding(0, 0, dp(6), 0);
        burstCfgRow.addView(burstLbl);

        Spinner burstDriveSpinner = makeStyledSpinner(
                optionTitles(Z8CamController.BURST_DRIVES), burstDriveIdx, new IndexSelected() {
                    @Override
                    public void onSelected(int pos) {
                        burstDriveIdx = pos;
                    }
                });
        LinearLayout.LayoutParams bdLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bdLp.setMargins(0, 0, dp(6), 0);
        burstDriveSpinner.setLayoutParams(bdLp);
        burstCfgRow.addView(burstDriveSpinner);

        final EditText durEdit = new EditText(ctx);
        durEdit.setText(burstDurationText);
        durEdit.setHint("1000");
        durEdit.setHintTextColor(COL_MUTED);
        durEdit.setTextColor(COL_TEXT);
        durEdit.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        durEdit.setTypeface(Typeface.MONOSPACE);
        durEdit.setInputType(InputType.TYPE_CLASS_NUMBER);
        durEdit.setSingleLine(true);
        durEdit.setBackground(roundedBox(COL_SURFACE_ALT, COL_BORDER, 6));
        durEdit.setPadding(dp(8), dp(6), dp(8), dp(6));
        LinearLayout.LayoutParams deLp = new LinearLayout.LayoutParams(
                dp(74), ViewGroup.LayoutParams.WRAP_CONTENT);
        durEdit.setLayoutParams(deLp);
        durEdit.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                burstDurationText = s != null ? s.toString().trim() : "";
            }
        });
        burstCfgRow.addView(durEdit);

        TextView msLbl = makeMutedLabel("ms");
        msLbl.setPadding(dp(4), 0, dp(6), 0);
        burstCfgRow.addView(msLbl);

        final CheckBox gripChk = new CheckBox(ctx);
        gripChk.setText(t("gui.cam.chk_grip"));
        gripChk.setTextColor(COL_TEXT);
        gripChk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        gripChk.setChecked(burstUseGrip);
        gripChk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                burstUseGrip = gripChk.isChecked();
            }
        });
        burstCfgRow.addView(gripChk);
        page.addView(burstCfgRow);

        Button burstBtn = makeActionButton(t("gui.cam.btn_burst"), COL_AMBER, busyManagedButtons);
        burstBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onContinuousBurst();
            }
        });
        page.addView(burstBtn);

        page.addView(makeHairline());

        // 5. Quick Settings (Exposure / AF / VR / Drive / Subject)
        page.addView(makeSectionHeader(t("gui.cam.sec_controls")));

        vrSpinner = makeKeepSpinner(Z8CamController.VR_MODES, vrIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                vrIdx = pos;
            }
        });
        afModeSpinner = makeKeepSpinner(Z8CamController.AF_MODES, afModeIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                afModeIdx = pos;
            }
        });
        driveSpinner = makeKeepSpinner(Z8CamController.DRIVES, driveIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                driveIdx = pos;
            }
        });
        subjectSpinner = makeKeepSpinner(Z8CamController.SUBJECTS, subjectIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                subjectIdx = pos;
            }
        });
        modeSpinner = makeKeepSpinner(Z8CamController.EXPOSURE_MODES, modeIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                modeIdx = pos;
            }
        });
        isoSpinner = makeKeepSpinner(Z8CamController.ISOS, isoIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                isoIdx = pos;
            }
        });
        shutterSpinner = makeKeepSpinner(Z8CamController.SHUTTERS, shutterIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                shutterIdx = pos;
            }
        });
        apertureSpinner = makeKeepSpinner(Z8CamController.APERTURES, apertureIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                apertureIdx = pos;
            }
        });
        afAreaSpinner = makeKeepSpinner(Z8CamController.AF_AREAS, afAreaIdx, new IndexSelected() {
            @Override
            public void onSelected(int pos) {
                afAreaIdx = pos;
            }
        });

        page.addView(makeSettingPairRow(
                t("gui.cam.lbl_vr"), vrSpinner,
                t("gui.cam.lbl_af_mode"), afModeSpinner));
        page.addView(makeSettingPairRow(
                t("gui.cam.lbl_drive"), driveSpinner,
                t("gui.cam.lbl_subject"), subjectSpinner));
        page.addView(makeSettingPairRow(
                t("gui.cam.lbl_mode"), modeSpinner,
                t("gui.cam.lbl_iso"), isoSpinner));
        page.addView(makeSettingPairRow(
                t("gui.cam.lbl_shutter"), shutterSpinner,
                t("gui.cam.lbl_aperture"), apertureSpinner));
        page.addView(makeSettingSingleRow(t("gui.cam.lbl_af_area"), afAreaSpinner));

        LinearLayout applyRow = new LinearLayout(ctx);
        applyRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams arLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        arLp.setMargins(0, dp(6), 0, 0);
        applyRow.setLayoutParams(arLp);

        Button applyBtn = makeRowButton(t("gui.cam.btn_apply"), COL_ACCENT, 0, dp(4), busyManagedButtons);
        applyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onApplySettings();
            }
        });
        Button resetBtn = makeRowButton(t("gui.cam.btn_clear"), COL_BTN_DARK, dp(4), 0, busyManagedButtons);
        resetBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onResetSettings();
            }
        });
        applyRow.addView(applyBtn);
        applyRow.addView(resetBtn);
        page.addView(applyRow);

        page.addView(makeHairline());

        // 6. Destination Region (strictly JP <-> CN, 0xF006 / 0xF004)
        page.addView(makeSectionHeader(t("gui.z8.lbl_region") + " (JP <-> CN)"));
        page.addView(buildRegionCard(busyManagedButtons));

        page.addView(makeHairline());

        // 7. USB Cooling & 4-Zone Thermal Telemetry (z8 usb-prio)
        page.addView(makeSectionHeader(t("gui.usbprio.lbl_section")));
        page.addView(buildUsbPrioCard(busyManagedButtons));

        updateTransportUi();
        renderStatusToLcd();
        renderRegionReadout();
        renderUsbPrioReadout();

        ScrollView sv = new ScrollView(ctx);
        sv.setFillViewport(true);
        sv.addView(page, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return sv;
    }

    void refreshCliStatus() {
        updateTransportUi();
    }

    void dispose() {
        if (lastLvBitmap != null && !lastLvBitmap.isRecycled()) {
            lastLvBitmap.recycle();
        }
        lastLvBitmap = null;
        deleteQuietly(new File(host.getContext().getCacheDir(), CACHE_LV_JPG));
        deleteQuietly(new File(host.getContext().getCacheDir(), CACHE_LV_META));
    }

    // ---- Shoulder-LCD Construction ----

    private LinearLayout buildShoulderLcdCard() {
        Context ctx = host.getContext();
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedBox(COL_SURFACE, COL_BORDER, 6));
        card.setPadding(dp(10), dp(8), dp(10), dp(8));

        lcdMode = makeLcdValue("-");
        lcdShutter = makeLcdValue("-");
        lcdAperture = makeLcdValue("-");
        lcdIso = makeLcdValue("-");
        lcdEv = makeLcdValue("-");
        lcdDrive = makeLcdValue("-");
        lcdVr = makeLcdValue("-");
        lcdLensVr = makeLcdValue("-");
        lcdAf = makeLcdValue("-");
        lcdSynchroVr = makeLcdValue("-");

        LinearLayout row1 = new LinearLayout(ctx);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(makeLcdCell(t("gui.cam.lcd_mode"), lcdMode, 0.9f));
        row1.addView(makeLcdCell(t("gui.cam.lcd_shutter"), lcdShutter, 1.3f));
        row1.addView(makeLcdCell(t("gui.cam.lcd_aperture"), lcdAperture, 1.1f));
        row1.addView(makeLcdCell(t("gui.cam.lcd_iso"), lcdIso, 1.0f));
        card.addView(row1);

        LinearLayout row2 = new LinearLayout(ctx);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r2Lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        r2Lp.setMargins(0, dp(6), 0, 0);
        row2.setLayoutParams(r2Lp);
        row2.addView(makeLcdCell(t("gui.cam.lcd_ev"), lcdEv, 1.0f));
        row2.addView(makeLcdCell(t("gui.cam.lcd_drive"), lcdDrive, 1.3f));
        row2.addView(makeLcdCell(t("gui.cam.lcd_vr"), lcdVr, 1.0f));
        row2.addView(makeLcdCell(t("gui.cam.lcd_lens_vr"), lcdLensVr, 1.0f));
        card.addView(row2);

        LinearLayout row3 = new LinearLayout(ctx);
        row3.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r3Lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        r3Lp.setMargins(0, dp(6), 0, 0);
        row3.setLayoutParams(r3Lp);
        row3.addView(makeLcdCell(t("gui.cam.lcd_af"), lcdAf, 2.3f));
        row3.addView(makeLcdCell(t("gui.cam.lcd_synchro_vr"), lcdSynchroVr, 1.3f));
        card.addView(row3);

        return card;
    }

    private LinearLayout makeLcdCell(String caption, TextView valueView, float weight) {
        Context ctx = host.getContext();
        LinearLayout cell = new LinearLayout(ctx);
        cell.setOrientation(LinearLayout.VERTICAL);
        cell.setPadding(0, 0, dp(4), 0);
        cell.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, weight));

        TextView cap = new TextView(ctx);
        cap.setText(caption);
        cap.setTextColor(COL_MUTED);
        cap.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        cap.setSingleLine(true);
        cap.setEllipsize(TextUtils.TruncateAt.END);
        cell.addView(cap);
        cell.addView(valueView);
        return cell;
    }

    private TextView makeLcdValue(String initial) {
        TextView tv = new TextView(host.getContext());
        tv.setText(initial);
        tv.setTextColor(COL_TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        tv.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tv.setSingleLine(true);
        tv.setEllipsize(TextUtils.TruncateAt.END);
        return tv;
    }

    private void renderStatusToLcd() {
        if (lcdMode == null) {
            return;
        }
        Z8CamController.CameraStatus st = lastStatus;
        if (st == null) {
            lcdMode.setText("-");
            lcdShutter.setText("-");
            lcdAperture.setText("-");
            lcdIso.setText("-");
            lcdEv.setText("-");
            lcdDrive.setText("-");
            lcdVr.setText("-");
            lcdLensVr.setText("-");
            lcdAf.setText("-");
            lcdSynchroVr.setText("-");
            return;
        }
        lcdMode.setText(st.exposureMode);
        lcdShutter.setText(st.shutter);
        lcdAperture.setText(st.aperture);
        lcdIso.setText(st.isoDisplay());
        lcdEv.setText(st.evShortDisplay());
        lcdDrive.setText(st.driveDisplay());
        lcdVr.setText(st.stillVR);
        lcdLensVr.setText(st.lensVR);
        lcdAf.setText(st.afSummaryDisplay());
        lcdSynchroVr.setText(st.synchroVR);
    }

    // ---- Region (JP <-> CN) Card ----

    private LinearLayout buildRegionCard(List<Button> busyManagedButtons) {
        Context ctx = host.getContext();
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedBox(COL_SURFACE, COL_BORDER, 6));
        card.setPadding(dp(10), dp(8), dp(10), dp(8));

        regionReadoutView = new TextView(ctx);
        regionReadoutView.setText("-");
        regionReadoutView.setTextColor(COL_TEXT);
        regionReadoutView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        regionReadoutView.setTypeface(Typeface.MONOSPACE);
        regionReadoutView.setTextIsSelectable(true);
        regionReadoutView.setPadding(dp(2), dp(2), dp(2), dp(6));
        card.addView(regionReadoutView);

        LinearLayout cfgRow = new LinearLayout(ctx);
        cfgRow.setOrientation(LinearLayout.HORIZONTAL);
        cfgRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams cfgLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cfgLp.setMargins(0, dp(2), 0, dp(6));
        cfgRow.setLayoutParams(cfgLp);

        Spinner regionDestSpinner = makeStyledSpinner(
                optionTitles(Z8CamController.PUBLIC_REGIONS), regionDestIdx, new IndexSelected() {
                    @Override
                    public void onSelected(int pos) {
                        regionDestIdx = pos;
                    }
                });
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        spLp.setMargins(0, 0, dp(10), 0);
        regionDestSpinner.setLayoutParams(spLp);
        cfgRow.addView(regionDestSpinner);

        final CheckBox matchWireChk = new CheckBox(ctx);
        matchWireChk.setText(t("gui.z8.chk_match_wireless"));
        matchWireChk.setTextColor(COL_TEXT);
        matchWireChk.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        matchWireChk.setChecked(regionMatchWireless);
        matchWireChk.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                regionMatchWireless = matchWireChk.isChecked();
            }
        });
        cfgRow.addView(matchWireChk);
        card.addView(cfgRow);

        LinearLayout btnRow = new LinearLayout(ctx);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button readBtn = makeRowButton(t("gui.z8.btn_region_read"), COL_BTN_DARK, 0, dp(4), busyManagedButtons);
        readBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onReadRegion();
            }
        });
        Button setBtn = makeRowButton(t("gui.z8.btn_region_set"), COL_AMBER, dp(4), 0, busyManagedButtons);
        setBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmAndSetRegion();
            }
        });
        btnRow.addView(readBtn);
        btnRow.addView(setBtn);
        card.addView(btnRow);

        return card;
    }

    private void renderRegionReadout() {
        if (regionReadoutView == null) {
            return;
        }
        if (lastRegionStatus == null) {
            regionReadoutView.setText("-");
            return;
        }
        regionReadoutView.setText(lastRegionStatus.formatReadout());
    }

    // ---- USB Cooling / 4-Zone Thermal Telemetry Card (z8 usb-prio) ----

    private LinearLayout buildUsbPrioCard(List<Button> busyManagedButtons) {
        Context ctx = host.getContext();
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundedBox(COL_SURFACE, COL_BORDER, 6));
        card.setPadding(dp(10), dp(8), dp(10), dp(8));

        usbPrioReadoutView = new TextView(ctx);
        usbPrioReadoutView.setText(t("gui.usbprio.mode_unknown") + " | " + t("gui.usbprio.warn_unknown"));
        usbPrioReadoutView.setTextColor(COL_TEXT);
        usbPrioReadoutView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        usbPrioReadoutView.setTypeface(Typeface.MONOSPACE);
        usbPrioReadoutView.setTextIsSelectable(true);
        usbPrioReadoutView.setPadding(dp(2), dp(2), dp(2), dp(4));
        card.addView(usbPrioReadoutView);

        TextView hintView = makeMutedLabel(t("gui.usbprio.hint"));
        hintView.setPadding(dp(2), 0, dp(2), dp(6));
        card.addView(hintView);

        LinearLayout btnRow = new LinearLayout(ctx);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button stBtn = makeRowButton(t("gui.usbprio.btn_status"), COL_BTN_DARK, 0, dp(4), busyManagedButtons);
        stBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onUsbPrioAction("status");
            }
        });
        Button trBtn = makeRowButton(t("gui.usbprio.btn_transfer"), COL_GREEN, dp(4), dp(4), busyManagedButtons);
        trBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onUsbPrioAction("transfer");
            }
        });
        Button shBtn = makeRowButton(t("gui.usbprio.btn_shooting"), COL_AMBER, dp(4), 0, busyManagedButtons);
        shBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onUsbPrioAction("shooting");
            }
        });
        btnRow.addView(stBtn);
        btnRow.addView(trBtn);
        btnRow.addView(shBtn);
        card.addView(btnRow);
        return card;
    }

    private void renderUsbPrioReadout() {
        if (usbPrioReadoutView == null) {
            return;
        }
        if (lastUsbPrioStatus == null) {
            usbPrioReadoutView.setText(t("gui.usbprio.mode_unknown") + " | " + t("gui.usbprio.warn_unknown"));
            usbPrioReadoutView.setTextColor(COL_TEXT);
            return;
        }
        usbPrioReadoutView.setText(lastUsbPrioStatus.formatReadout());
        if (lastUsbPrioStatus.maxWarnLevel >= 1 || lastUsbPrioStatus.hotCardIcon) {
            usbPrioReadoutView.setTextColor(COL_RED);
        } else if (lastUsbPrioStatus.thermalValid && lastUsbPrioStatus.maxC >= 52.0) {
            usbPrioReadoutView.setTextColor(COL_AMBER);
        } else if ("transfer".equals(lastUsbPrioStatus.mode)) {
            usbPrioReadoutView.setTextColor(COL_GREEN);
        } else {
            usbPrioReadoutView.setTextColor(COL_TEXT);
        }
    }

    private void onUsbPrioAction(final String action) {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob("z8 usb-prio " + action, new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildUsbPrioCommand(
                        binPath, transport, addr, action, lang);
                String jsonOut;
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    jsonOut = res.output;
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    jsonOut = simState.applyUsbPrio(action);
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }

                final Z8CamController.UsbPrioStatus parsed = Z8CamController.parseUsbPrioStatusJson(jsonOut);
                if (parsed == null) {
                    throw new IOException("Failed to parse z8 usb-prio JSON");
                }
                lastUsbPrioStatus = parsed;
                host.appendLog("INFO", parsed.formatReadout());
                host.postMain(new Runnable() {
                    @Override
                    public void run() {
                        renderUsbPrioReadout();
                    }
                });
            }
        });
    }

    private String selectedRegionDest() {
        if (regionDestIdx >= 0 && regionDestIdx < Z8CamController.PUBLIC_REGIONS.size()) {
            return Z8CamController.PUBLIC_REGIONS.get(regionDestIdx).cliValue;
        }
        return "JP";
    }

    private void onReadRegion() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.z8.btn_region_read"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildRegionReadCommand(
                        binPath, transport, addr, lang);
                String jsonOut;
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    jsonOut = res.output;
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    jsonOut = simState.regionStatusJson();
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }

                final Z8CamController.RegionStatus parsed = Z8CamController.parseRegionStatusJson(jsonOut);
                if (parsed == null) {
                    throw new IOException("Failed to parse z8 region-read JSON");
                }
                lastRegionStatus = parsed;
                host.appendLog("INFO", String.format(Locale.US,
                        "Region: %s (%s) | Radio=%s (%s)",
                        parsed.destinationShort, parsed.destinationCode,
                        parsed.wirelessCode, parsed.wirelessProfile));
                host.postMain(new Runnable() {
                    @Override
                    public void run() {
                        renderRegionReadout();
                    }
                });
            }
        });
    }

    private void confirmAndSetRegion() {
        final String dest = Z8CamController.normalizePublicRegion(selectedRegionDest());
        final boolean matchWire = regionMatchWireless;
        final String destCode = "JP".equals(dest) ? "0x00" : "0x09";
        final String wireSummary = matchWire
                ? ("default " + Z8CamController.defaultWirelessForPublicRegion(dest))
                : "preserve current";
        final String curSummary = lastRegionStatus != null
                ? (lastRegionStatus.destinationShort + " (" + lastRegionStatus.destinationCode
                        + "), Radio=" + lastRegionStatus.wirelessCode)
                : "(unread)";

        Context ctx = host.getContext();
        LinearLayout dlgBox = new LinearLayout(ctx);
        dlgBox.setOrientation(LinearLayout.VERTICAL);
        dlgBox.setPadding(dp(20), dp(12), dp(20), dp(8));

        TextView msg = new TextView(ctx);
        msg.setText(String.format(Locale.US,
                "Current: %s\nTarget:  %s (%s) | Radio: %s\n\n"
                        + "0x94FE/0xF004 (p3=0) flushes RID 0x4C to SNOR and resets RID 0x08 user settings.\n\n%s",
                curSummary, dest, destCode, wireSummary, t("gui.dialog.confirm_prompt")));
        msg.setTypeface(Typeface.MONOSPACE);
        msg.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        dlgBox.addView(msg);

        final EditText confirmInput = new EditText(ctx);
        confirmInput.setHint(t("gui.dialog.confirm_placeholder"));
        confirmInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        dlgBox.addView(confirmInput);

        new AlertDialog.Builder(ctx)
                .setTitle(t("gui.dialog.confirm_title"))
                .setView(dlgBox)
                .setNegativeButton(t("gui.dialog.cancel"), null)
                .setPositiveButton(t("gui.dialog.ok"), new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String typed = confirmInput.getText() != null
                                ? confirmInput.getText().toString().trim() : "";
                        if (!"YES".equals(typed)) {
                            host.appendLog("WARN", "Region switch aborted: YES required");
                            host.toast(t("gui.dialog.confirm_mismatch"));
                            return;
                        }
                        executeSetRegion(dest, matchWire);
                    }
                })
                .show();
    }

    private void executeSetRegion(final String dest, final boolean matchWireless) {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.z8.btn_region_set"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildRegionSetCommand(
                        binPath, transport, addr, dest, matchWireless, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);

                    // Readback verify updated region via z8 region-read --json
                    Z8CamController.CommandSpec rbSpec = Z8CamController.buildRegionReadCommand(
                            binPath, transport, addr, lang);
                    Z8CamController.ExecResult rbRes = Z8CamController.execute(
                            rbSpec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (rbRes.succeeded()) {
                        Z8CamController.RegionStatus rb = Z8CamController.parseRegionStatusJson(rbRes.output);
                        if (rb != null) {
                            lastRegionStatus = rb;
                            host.postMain(new Runnable() {
                                @Override
                                public void run() {
                                    renderRegionReadout();
                                }
                            });
                        }
                    }
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    Z8CamController.RegionStatus updated = simState.applyRegion(dest, matchWireless);
                    lastRegionStatus = updated;
                    host.appendLog("INFO", String.format(Locale.US,
                            "=> OK 0xF004 committed (sim): dest=%s (%s) wireless=%s",
                            updated.destinationShort, updated.destinationCode, updated.wirelessCode));
                    host.postMain(new Runnable() {
                        @Override
                        public void run() {
                            renderRegionReadout();
                        }
                    });
                } else {
                    requireCliOrSimMessage(spec);
                }
            }
        });
    }

    // ---- Camera Actions ----

    private String selectedTransport() {
        if (transportIdx >= 0 && transportIdx < Z8CamController.TRANSPORTS.size()) {
            return Z8CamController.TRANSPORTS.get(transportIdx).cliValue;
        }
        return "ptpip";
    }

    private String selectedMedia() {
        return mediaIdx == 1 ? "sdram" : "card";
    }

    private String selectedBurstDrive() {
        if (burstDriveIdx >= 0 && burstDriveIdx < Z8CamController.BURST_DRIVES.size()) {
            return Z8CamController.BURST_DRIVES.get(burstDriveIdx).cliValue;
        }
        return "CH";
    }

    private File findCliBinary() {
        Context ctx = host.getContext();
        List<File> dirs = new ArrayList<>();
        if (ctx.getApplicationInfo() != null && ctx.getApplicationInfo().nativeLibraryDir != null) {
            dirs.add(new File(ctx.getApplicationInfo().nativeLibraryDir));
        }
        dirs.add(ctx.getFilesDir());
        File ext = ctx.getExternalFilesDir(null);
        if (ext != null) {
            dirs.add(ext);
        }
        dirs.add(new File("/data/local/tmp"));
        return Z8CamController.resolveCliBinary(null, System.getenv("NKNOPEN_BIN"), dirs);
    }

    private void updateTransportUi() {
        if (ptpipRow != null) {
            ptpipRow.setVisibility("ptpip".equals(selectedTransport()) ? View.VISIBLE : View.GONE);
        }
        if (cliBadgeView == null) {
            return;
        }
        File cli = findCliBinary();
        if (cli != null) {
            cliBadgeView.setText(t("gui.toolbar.binary_found"));
            cliBadgeView.setBackground(roundedBox(COL_GREEN, COL_GREEN, 5));
        } else if ("sim".equals(selectedTransport())) {
            cliBadgeView.setText("SIM");
            cliBadgeView.setBackground(roundedBox(COL_AMBER, COL_AMBER, 5));
        } else {
            cliBadgeView.setText(t("gui.toolbar.binary_missing"));
            cliBadgeView.setBackground(roundedBox(COL_BTN_DARK, COL_BORDER, 5));
        }
    }

    private String requireCliOrSimMessage(Z8CamController.CommandSpec spec) throws IOException {
        host.appendLog("WARN", "CLI binary not found for: " + spec.formatCommandLine());
        File filesDir = host.getContext().getFilesDir();
        throw new IOException("nknopen CLI not installed (place nknopen-android-arm64 in "
                + filesDir.getAbsolutePath() + "/nknopen or /data/local/tmp/nknopen-android-arm64, or select sim)");
    }

    private void onRefreshStatus() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final boolean hm = hostMode;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_refresh"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildStatusCommand(
                        binPath, transport, addr, hm, lang);
                String jsonOut;
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    jsonOut = res.output;
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    jsonOut = simState.statusJson(hm);
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }

                final Z8CamController.CameraStatus parsed = Z8CamController.parseStatusJson(jsonOut);
                if (parsed == null) {
                    throw new IOException("Failed to parse z8 cam status JSON");
                }
                lastStatus = parsed;
                host.appendLog("INFO", String.format(Locale.US,
                        "Status: %s %s %s ISO %s | %s | %s | VR=%s",
                        parsed.exposureMode, parsed.shutter, parsed.aperture,
                        parsed.isoDisplay(), parsed.driveDisplay(),
                        parsed.afSummaryDisplay(), parsed.stillVR));
                host.postMain(new Runnable() {
                    @Override
                    public void run() {
                        renderStatusToLcd();
                    }
                });
            }
        });
    }

    private void onAfDrive() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final boolean hm = hostMode;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_af_drive"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildAfDriveCommand(
                        binPath, transport, addr, hm, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", "=> OK 0x90C1 AfDrive (sim)");
                } else {
                    requireCliOrSimMessage(spec);
                }
            }
        });
    }

    private void onSingleShot() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String media = selectedMedia();
        final boolean withAf = afBeforeShot;
        final boolean hm = hostMode;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_shoot"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String outPath = "";
                if ("sdram".equals(media)) {
                    File capDir = getCaptureOutputDir();
                    String ts = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
                    outPath = new File(capDir, "z8-shot-" + ts + ".nef").getAbsolutePath();
                }
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildShootCommand(
                        binPath, transport, addr, media, withAf, hm, outPath, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                } else if ("sim".equals(transport)) {
                    int n = simState.nextFrameNumber();
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", "=> OK Z8 capture #" + n + " (media=" + media + ", af=" + withAf + ")");
                } else {
                    requireCliOrSimMessage(spec);
                }
            }
        });
    }

    private void onContinuousBurst() {
        final int durationMs = Z8CamController.parseBurstDurationMs(burstDurationText);
        if (durationMs < 0) {
            host.toast(t("gui.cam.msg_bad_duration"));
            return;
        }
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String drive = selectedBurstDrive();
        final String media = selectedMedia();
        final boolean grip = burstUseGrip;
        final boolean hm = hostMode;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_burst"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String outDir = "";
                if ("sdram".equals(media)) {
                    String ts = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
                    outDir = new File(getCaptureOutputDir(), "z8-burst-" + ts).getAbsolutePath();
                }
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildBurstCommand(
                        binPath, transport, addr, drive, durationMs, media, grip, hm, outDir, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    int timeout = Math.max(Z8CamController.DEFAULT_CMD_TIMEOUT_MS, durationMs + 15000);
                    Z8CamController.ExecResult res = Z8CamController.execute(spec, timeout);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", String.format(Locale.US,
                            "=> OK Z8 Burst (sim): drive=%s duration=%dms media=%s grip=%s",
                            drive, durationMs, media, grip));
                } else {
                    requireCliOrSimMessage(spec);
                }
            }
        });
    }

    private void onApplySettings() {
        final Z8CamController.SetOptions opts = new Z8CamController.SetOptions();
        opts.hostMode = hostMode;
        opts.vr = selectedKeepValue(Z8CamController.VR_MODES, vrIdx);
        opts.afMode = selectedKeepValue(Z8CamController.AF_MODES, afModeIdx);
        opts.drive = selectedKeepValue(Z8CamController.DRIVES, driveIdx);
        opts.subject = selectedKeepValue(Z8CamController.SUBJECTS, subjectIdx);
        opts.mode = selectedKeepValue(Z8CamController.EXPOSURE_MODES, modeIdx);
        opts.iso = selectedKeepValue(Z8CamController.ISOS, isoIdx);
        opts.shutter = selectedKeepValue(Z8CamController.SHUTTERS, shutterIdx);
        opts.aperture = selectedKeepValue(Z8CamController.APERTURES, apertureIdx);
        opts.afArea = selectedKeepValue(Z8CamController.AF_AREAS, afAreaIdx);

        if (!opts.hasAnySetting()) {
            host.toast(t("gui.cam.msg_no_settings"));
            return;
        }

        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_apply"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildSetCommand(
                        binPath, transport, addr, opts, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                    // Refresh status so Shoulder-LCD reflects applied properties
                    Z8CamController.CommandSpec stSpec = Z8CamController.buildStatusCommand(
                            binPath, transport, addr, opts.hostMode, lang);
                    Z8CamController.ExecResult stRes = Z8CamController.execute(
                            stSpec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (stRes.succeeded()) {
                        Z8CamController.CameraStatus st = Z8CamController.parseStatusJson(stRes.output);
                        if (st != null) {
                            lastStatus = st;
                            host.postMain(new Runnable() {
                                @Override
                                public void run() {
                                    renderStatusToLcd();
                                }
                            });
                        }
                    }
                } else if ("sim".equals(transport)) {
                    int n = simState.apply(opts);
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", "=> Applied " + n + " Z8 camera setting(s) (sim)");
                    lastStatus = Z8CamController.parseStatusJson(simState.statusJson(opts.hostMode));
                    host.postMain(new Runnable() {
                        @Override
                        public void run() {
                            renderStatusToLcd();
                        }
                    });
                } else {
                    requireCliOrSimMessage(spec);
                }
            }
        });
    }

    private void onResetSettings() {
        vrIdx = 0;
        afModeIdx = 0;
        driveIdx = 0;
        subjectIdx = 0;
        modeIdx = 0;
        isoIdx = 0;
        shutterIdx = 0;
        apertureIdx = 0;
        afAreaIdx = 0;
        resetSpinner(vrSpinner);
        resetSpinner(afModeSpinner);
        resetSpinner(driveSpinner);
        resetSpinner(subjectSpinner);
        resetSpinner(modeSpinner);
        resetSpinner(isoSpinner);
        resetSpinner(shutterSpinner);
        resetSpinner(apertureSpinner);
        resetSpinner(afAreaSpinner);
    }

    private void onStartLiveView() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_lv_start"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildLiveViewStartCommand(
                        binPath, transport, addr, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                } else if ("sim".equals(transport)) {
                    simState.setLiveViewActive(true);
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", "=> OK 0x9201 StartLiveView (sim)");
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }
                liveViewStarted = true;
            }
        });
    }

    private void onStopLiveView() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_lv_stop"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildLiveViewStopCommand(
                        binPath, transport, addr, lang);
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                } else if ("sim".equals(transport)) {
                    simState.setLiveViewActive(false);
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    host.appendLog("INFO", "=> OK 0x9202 EndLiveView (sim)");
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }
                liveViewStarted = false;
            }
        });
    }

    private void onGrabLiveViewFrame() {
        final String transport = selectedTransport();
        final String addr = ptpipAddr;
        final boolean noAutoStart = liveViewStarted;
        final String lang = host.currentLocale();
        final File cli = findCliBinary();

        host.runCameraJob(t("gui.cam.btn_lv_grab"), new ThrowingWork() {
            @Override
            public void run() throws Exception {
                File cacheDir = host.getContext().getCacheDir();
                File jpgFile = new File(cacheDir, CACHE_LV_JPG);
                File metaFile = new File(cacheDir, CACHE_LV_META);
                deleteQuietly(metaFile);

                String binPath = cli != null ? cli.getAbsolutePath() : "nknopen";
                Z8CamController.CommandSpec spec = Z8CamController.buildLiveViewGrabCommand(
                        binPath, transport, addr,
                        jpgFile.getAbsolutePath(), metaFile.getAbsolutePath(),
                        noAutoStart, lang);

                Z8CamController.LiveViewMeta meta = null;
                if (cli != null) {
                    host.appendLog("INFO", "$ " + spec.formatCommandLine());
                    Z8CamController.ExecResult res = Z8CamController.execute(
                            spec, Z8CamController.DEFAULT_CMD_TIMEOUT_MS);
                    if (!res.succeeded()) {
                        deleteQuietly(metaFile);
                        throw new IOException(formatExecFailure(res));
                    }
                    logOutputLines(res.output);
                    if (metaFile.isFile()) {
                        meta = Z8CamController.parseLiveViewMetaJson(readUtf8File(metaFile));
                        deleteQuietly(metaFile);
                    }
                    if (meta == null) {
                        meta = Z8CamController.parseLiveViewCliLine(res.output);
                    }
                } else if ("sim".equals(transport)) {
                    host.appendLog("INFO", "[IN-APP SIM] " + spec.formatCommandLine());
                    int frameNo = simState.nextFrameNumber();
                    int bytes = writeSimLiveViewJpeg(jpgFile, frameNo);
                    meta = simState.buildSimLiveViewMeta(bytes, 720, 480, jpgFile.getAbsolutePath());
                } else {
                    requireCliOrSimMessage(spec);
                    return;
                }

                if (!jpgFile.isFile() || jpgFile.length() == 0) {
                    throw new IOException("LiveView frame file missing or empty: " + jpgFile.getName());
                }
                final Bitmap decoded = BitmapFactory.decodeFile(jpgFile.getAbsolutePath());
                if (decoded == null) {
                    throw new IOException("BitmapFactory.decodeFile failed for " + jpgFile.getName());
                }
                final Z8CamController.LiveViewMeta finalMeta = meta;
                final String summary = (finalMeta != null)
                        ? ("LiveView: " + finalMeta.formatSummary())
                        : String.format(Locale.US, "LiveView: %dx%d | %.1f KiB",
                                decoded.getWidth(), decoded.getHeight(), jpgFile.length() / 1024.0);
                host.appendLog("INFO", summary);

                host.postMain(new Runnable() {
                    @Override
                    public void run() {
                        Bitmap prev = lastLvBitmap;
                        lastLvBitmap = decoded;
                        lastLvMeta = finalMeta;
                        lastLvMetaLine = summary;
                        if (lvImageView != null) {
                            lvImageView.setImageBitmap(decoded);
                            lvImageView.setOverlayMeta(finalMeta);
                        }
                        if (lvMetaView != null) {
                            lvMetaView.setText(summary);
                        }
                        if (prev != null && prev != decoded && !prev.isRecycled()) {
                            prev.recycle();
                        }
                    }
                });
            }
        });
    }

    private int writeSimLiveViewJpeg(File outFile, int frameNo) throws IOException {
        int w = 720;
        int h = 480;
        Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
        try {
            Canvas c = new Canvas(bmp);
            c.drawColor(0xFF101820);

            Paint grid = new Paint(Paint.ANTI_ALIAS_FLAG);
            grid.setColor(0xFF233242);
            grid.setStrokeWidth(1.5f);
            c.drawLine(w / 3f, 0, w / 3f, h, grid);
            c.drawLine(2f * w / 3f, 0, 2f * w / 3f, h, grid);
            c.drawLine(0, h / 3f, w, h / 3f, grid);
            c.drawLine(0, 2f * h / 3f, w, 2f * h / 3f, grid);

            Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
            border.setStyle(Paint.Style.STROKE);
            border.setColor(0xFF2F9BFF);
            border.setStrokeWidth(2f);
            c.drawRect(12, 12, w - 12, h - 12, border);

            Paint txt = new Paint(Paint.ANTI_ALIAS_FLAG);
            txt.setColor(0xFFE6EDF3);
            txt.setTypeface(Typeface.MONOSPACE);
            txt.setTextSize(22f);
            txt.setTextAlign(Paint.Align.CENTER);
            c.drawText("Z8 LIVEVIEW SIM #" + frameNo, w / 2f, h / 2f - 10f, txt);

            txt.setColor(0xFF8B9BB0);
            txt.setTextSize(16f);
            Z8CamController.CameraStatus st = Z8CamController.parseStatusJson(simState.statusJson(hostMode));
            String info = st != null
                    ? (st.exposureMode + "  " + st.shutter + "  " + st.aperture + "  ISO " + st.isoDisplay())
                    : "720x480 JPEG";
            c.drawText(info, w / 2f, h / 2f + 22f, txt);

            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                bmp.compress(Bitmap.CompressFormat.JPEG, 88, fos);
                fos.flush();
            }
            return (int) outFile.length();
        } finally {
            bmp.recycle();
        }
    }

    // ---- View Helpers ----

    private interface IndexSelected {
        void onSelected(int pos);
    }

    private LinearLayout makeSettingPairRow(String lblA, Spinner spA, String lblB, Spinner spB) {
        Context ctx = host.getContext();
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(3), 0, dp(3));
        row.setLayoutParams(lp);
        row.addView(makeLabeledSpinnerCol(lblA, spA, 0, dp(4)));
        row.addView(makeLabeledSpinnerCol(lblB, spB, dp(4), 0));
        return row;
    }

    private LinearLayout makeSettingSingleRow(String lbl, Spinner sp) {
        Context ctx = host.getContext();
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(3), 0, dp(3));
        row.setLayoutParams(lp);
        row.addView(makeLabeledSpinnerCol(lbl, sp, 0, 0));
        return row;
    }

    private LinearLayout makeLabeledSpinnerCol(String label, Spinner sp, int leftMarginPx, int rightMarginPx) {
        Context ctx = host.getContext();
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(leftMarginPx, 0, rightMarginPx, 0);
        col.setLayoutParams(lp);

        TextView tv = makeMutedLabel(label);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        tv.setPadding(dp(2), 0, 0, dp(2));
        col.addView(tv);
        sp.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        col.addView(sp);
        return col;
    }

    private Spinner makeKeepSpinner(List<Z8CamController.Option> options, int initialIdx, IndexSelected listener) {
        List<String> labels = new ArrayList<>(options.size() + 1);
        labels.add(t("gui.cam.keep_option"));
        for (Z8CamController.Option opt : options) {
            labels.add(opt.title);
        }
        return makeStyledSpinner(labels, initialIdx, listener);
    }

    private Spinner makeStyledSpinner(List<String> labels, int initialIdx, final IndexSelected listener) {
        Context ctx = host.getContext();
        Spinner sp = new Spinner(ctx);
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(
                ctx, android.R.layout.simple_spinner_item, labels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(COL_TEXT);
                tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
                tv.setSingleLine(true);
                tv.setEllipsize(TextUtils.TruncateAt.END);
                return tv;
            }
        };
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        sp.setAdapter(adapter);
        int safeIdx = Math.max(0, Math.min(initialIdx, Math.max(0, labels.size() - 1)));
        sp.setSelection(safeIdx, false);
        sp.setBackground(roundedBox(COL_SURFACE_ALT, COL_BORDER, 6));
        sp.setPadding(dp(6), dp(5), dp(6), dp(5));
        sp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int pos, long id) {
                if (listener != null) {
                    listener.onSelected(pos);
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        return sp;
    }

    private Button makeActionButton(String label, int bgColor, List<Button> busyList) {
        Button b = new Button(host.getContext());
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setBackground(roundedBox(bgColor, COL_BORDER, 6));
        b.setPadding(dp(10), dp(9), dp(10), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        b.setLayoutParams(lp);
        if (busyList != null) {
            busyList.add(b);
        }
        return b;
    }

    private Button makeRowButton(
            String label, int bgColor, int leftMarginPx, int rightMarginPx, List<Button> busyList) {
        Button b = makeActionButton(label, bgColor, busyList);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(leftMarginPx, dp(4), rightMarginPx, dp(4));
        b.setLayoutParams(lp);
        return b;
    }

    private TextView makeSectionHeader(String title) {
        TextView tv = new TextView(host.getContext());
        tv.setText(title);
        tv.setTextColor(COL_TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(dp(2), 0, dp(2), dp(4));
        return tv;
    }

    private TextView makeMutedLabel(String text) {
        TextView tv = new TextView(host.getContext());
        tv.setText(text);
        tv.setTextColor(COL_MUTED);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        return tv;
    }

    private View makeHairline() {
        View v = new View(host.getContext());
        v.setBackgroundColor(COL_BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        lp.setMargins(0, dp(10), 0, dp(10));
        v.setLayoutParams(lp);
        return v;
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

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v,
                host.getContext().getResources().getDisplayMetrics()));
    }

    private String t(String key) {
        return host.t(key);
    }

    private static List<String> optionTitles(List<Z8CamController.Option> opts) {
        List<String> out = new ArrayList<>(opts.size());
        for (Z8CamController.Option o : opts) {
            out.add(o.title);
        }
        return out;
    }

    private static String selectedKeepValue(List<Z8CamController.Option> opts, int spinnerIdx) {
        int idx = spinnerIdx - 1;
        if (idx >= 0 && idx < opts.size()) {
            return opts.get(idx).cliValue;
        }
        return "";
    }

    private static void resetSpinner(Spinner sp) {
        if (sp != null) {
            sp.setSelection(0, false);
        }
    }

    private File getCaptureOutputDir() {
        Context ctx = host.getContext();
        File pics = ctx.getExternalFilesDir(Environment.DIRECTORY_PICTURES);
        if (pics == null) {
            pics = ctx.getCacheDir();
        }
        File dir = new File(pics, "nknopen-z8");
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return dir;
    }

    private void logOutputLines(String text) {
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        String[] lines = text.split("\\r?\\n");
        for (String line : lines) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                host.appendLog("INFO", trimmed);
            }
        }
    }

    private static String formatExecFailure(Z8CamController.ExecResult res) {
        if (res.timedOut) {
            return "Command timed out";
        }
        String out = res.output != null ? res.output.trim() : "";
        if (!out.isEmpty()) {
            String[] lines = out.split("\\r?\\n");
            return "exit " + res.exitCode + ": " + lines[lines.length - 1].trim();
        }
        return "Command failed (exit " + res.exitCode + ")";
    }

    private static String readUtf8File(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static void deleteQuietly(File f) {
        if (f != null && f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    // ---- LiveView ImageView with 0x9428 AF / Subject Box Overlay ----

    private static final class LiveViewCanvasView extends ImageView {
        private final Paint boxPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint placeholderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF boxRect = new RectF();
        private Z8CamController.LiveViewMeta overlayMeta;
        private String placeholderText = "";

        LiveViewCanvasView(Context context) {
            super(context);
            setScaleType(ScaleType.FIT_CENTER);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(COL_LV_BG);
            bg.setCornerRadius(TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_DIP, 6, context.getResources().getDisplayMetrics()));
            bg.setStroke(Math.round(TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_DIP, 1, context.getResources().getDisplayMetrics())), COL_BORDER);
            setBackground(bg);
            setClipToOutline(true);

            boxPaint.setStyle(Paint.Style.STROKE);
            boxPaint.setStrokeWidth(TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_DIP, 1.5f, context.getResources().getDisplayMetrics()));

            placeholderPaint.setColor(COL_MUTED);
            placeholderPaint.setTypeface(Typeface.MONOSPACE);
            placeholderPaint.setTextAlign(Paint.Align.CENTER);
            placeholderPaint.setTextSize(TypedValue.applyDimension(
                    TypedValue.COMPLEX_UNIT_SP, 12, context.getResources().getDisplayMetrics()));
        }

        void setOverlayMeta(Z8CamController.LiveViewMeta meta) {
            this.overlayMeta = meta;
            invalidate();
        }

        void setPlaceholderText(String text) {
            this.placeholderText = text != null ? text : "";
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            Drawable d = getDrawable();
            if (d == null || d.getIntrinsicWidth() <= 0 || d.getIntrinsicHeight() <= 0) {
                if (!placeholderText.isEmpty()) {
                    float cx = getWidth() / 2f;
                    float cy = getHeight() / 2f - (placeholderPaint.descent() + placeholderPaint.ascent()) / 2f;
                    canvas.drawText(placeholderText, cx, cy, placeholderPaint);
                }
                return;
            }
            Z8CamController.LiveViewMeta meta = overlayMeta;
            if (meta == null || meta.boxes.isEmpty()) {
                return;
            }
            int vw = getWidth() - getPaddingLeft() - getPaddingRight();
            int vh = getHeight() - getPaddingTop() - getPaddingBottom();
            if (vw <= 0 || vh <= 0) {
                return;
            }
            float iw = d.getIntrinsicWidth();
            float ih = d.getIntrinsicHeight();
            float scale = Math.min(vw / iw, vh / ih);
            float drawW = iw * scale;
            float drawH = ih * scale;
            float left = getPaddingLeft() + (vw - drawW) / 2f;
            float top = getPaddingTop() + (vh - drawH) / 2f;

            float srcW = meta.wholeDisplayWidth > 0 ? meta.wholeDisplayWidth
                    : (meta.jpegWidth > 0 ? meta.jpegWidth : iw);
            float srcH = meta.wholeDisplayHeight > 0 ? meta.wholeDisplayHeight
                    : (meta.jpegHeight > 0 ? meta.jpegHeight : ih);
            if (srcW <= 0 || srcH <= 0) {
                return;
            }
            float sx = drawW / srcW;
            float sy = drawH / srcH;
            boolean locked = (meta.focusJudgement == 1);

            for (Z8CamController.LiveViewBox b : meta.boxes) {
                if (b.width <= 0 || b.height <= 0) {
                    continue;
                }
                float bw = b.width * sx;
                float bh = b.height * sy;
                float cx = left + b.centerX * sx;
                float cy = top + b.centerY * sy;
                boxRect.set(cx - bw / 2f, cy - bh / 2f, cx + bw / 2f, cy + bh / 2f);
                boolean isSubject = meta.subjectStartIdx > 0 && b.index >= meta.subjectStartIdx;
                if (locked && !isSubject) {
                    boxPaint.setColor(COL_GREEN);
                } else if (isSubject) {
                    boxPaint.setColor(COL_AMBER);
                } else {
                    boxPaint.setColor(Color.WHITE);
                }
                canvas.drawRect(boxRect, boxPaint);
            }
        }
    }
}
