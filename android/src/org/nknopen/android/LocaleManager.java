// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Native-English-by-default flat JSON locale loader for nknopen Android.
 * Loads bundled res/raw/locale_en.json & locale_zh_cn.json and overlays any
 * external drop-in locales/<lang>.json placed in the app's external or private
 * files directory.
 */
final class LocaleManager {

    static final String DEFAULT_LOCALE = "en";
    private static final String PREFS_NAME = "nknopen_prefs";
    private static final String KEY_LANG = "lang";

    private final Context appCtx;
    private final Map<String, String> baseEn = new HashMap<>();
    private final Map<String, String> active = new HashMap<>();
    private String currentCode = DEFAULT_LOCALE;

    LocaleManager(Context context) {
        this.appCtx = context.getApplicationContext();
        loadRawInto(R.raw.locale_en, baseEn);
        SharedPreferences prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String saved = prefs.getString(KEY_LANG, DEFAULT_LOCALE);
        setLocale(saved, false);
    }

    String currentLocale() {
        return currentCode;
    }

    List<String> availableLocales() {
        Set<String> found = new LinkedHashSet<>();
        found.add("en");
        found.add("zh-CN");
        List<String> extras = new ArrayList<>();
        for (File dir : externalLocaleDirs()) {
            File[] files = dir.listFiles();
            if (files == null) {
                continue;
            }
            for (File f : files) {
                if (f.isFile() && f.getName().endsWith(".json") && !f.getName().startsWith(".")) {
                    String stem = f.getName().substring(0, f.getName().length() - 5);
                    if (!stem.isEmpty() && !found.contains(stem)) {
                        extras.add(stem);
                    }
                }
            }
        }
        Collections.sort(extras);
        found.addAll(extras);
        return new ArrayList<>(found);
    }

    String displayName(String code) {
        Map<String, String> m = loadCatalogFor(code);
        String nativeName = m.get("meta.native_name");
        if (nativeName != null && !nativeName.isEmpty()) {
            return nativeName;
        }
        return code;
    }

    void setLocale(String code, boolean persist) {
        String norm = normalize(code);
        Map<String, String> merged = new HashMap<>(baseEn);
        merged.putAll(loadCatalogFor(norm));
        active.clear();
        active.putAll(merged);
        currentCode = norm;
        if (persist) {
            appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    .edit()
                    .putString(KEY_LANG, norm)
                    .apply();
        }
    }

    String t(String key) {
        String v = active.get(key);
        if (v != null) {
            return v;
        }
        v = baseEn.get(key);
        return v != null ? v : key;
    }

    String tr(String key, String... kv) {
        String out = t(key);
        for (int i = 0; i + 1 < kv.length; i += 2) {
            out = out.replace("{" + kv[i] + "}", kv[i + 1] != null ? kv[i + 1] : "");
        }
        return out;
    }

    private String normalize(String code) {
        if (code == null || code.trim().isEmpty()) {
            return DEFAULT_LOCALE;
        }
        String s = code.trim().replace('_', '-');
        String low = s.toLowerCase(Locale.US);
        if (low.equals("en") || low.equals("en-us") || low.equals("en-gb")) {
            return "en";
        }
        if (low.equals("zh") || low.equals("zh-cn") || low.equals("zh-hans")) {
            return "zh-CN";
        }
        if (s.contains("/") || s.contains("\\") || s.contains("..")) {
            return DEFAULT_LOCALE;
        }
        return s;
    }

    private List<File> externalLocaleDirs() {
        List<File> dirs = new ArrayList<>();
        File ext = appCtx.getExternalFilesDir(null);
        if (ext != null) {
            dirs.add(new File(ext, "locales"));
        }
        dirs.add(new File(appCtx.getFilesDir(), "locales"));
        return dirs;
    }

    private Map<String, String> loadCatalogFor(String code) {
        Map<String, String> out = new HashMap<>();
        if ("en".equals(code)) {
            loadRawInto(R.raw.locale_en, out);
        } else if ("zh-CN".equals(code)) {
            loadRawInto(R.raw.locale_zh_cn, out);
        }
        // Apply external overrides (lower priority first, external files dir wins).
        List<File> dirs = externalLocaleDirs();
        for (int i = dirs.size() - 1; i >= 0; i--) {
            File f = new File(dirs.get(i), code + ".json");
            if (f.isFile()) {
                loadFileInto(f, out);
            }
        }
        return out;
    }

    private void loadRawInto(int resId, Map<String, String> dst) {
        try (InputStream in = appCtx.getResources().openRawResource(resId)) {
            parseFlatJson(readUtf8(in), dst);
        } catch (IOException | RuntimeException ignored) {
        }
    }

    private static void loadFileInto(File f, Map<String, String> dst) {
        try (InputStream in = new FileInputStream(f)) {
            parseFlatJson(readUtf8(in), dst);
        } catch (IOException ignored) {
        }
    }

    private static String readUtf8(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            bos.write(buf, 0, n);
        }
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void parseFlatJson(String text, Map<String, String> dst) {
        try {
            JSONObject obj = new JSONObject(text);
            Iterator<String> it = obj.keys();
            while (it.hasNext()) {
                String k = it.next();
                Object v = obj.opt(k);
                if (v instanceof String) {
                    dst.put(k, (String) v);
                }
            }
        } catch (JSONException ignored) {
        }
    }
}
