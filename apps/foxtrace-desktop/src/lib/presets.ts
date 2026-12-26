/**
 * Event category bitmask constants matching `crates/foxtrace-proto/src/event.rs`
 * and `browser/additions/foxtrace/common/FoxTraceEvent.h`.
 */
export const EVENT_CATEGORY_BITS = {
  canvas: 1 << 1,
  web_gl: 1 << 2,
  web_audio: 1 << 3,
  navigator: 1 << 4,
  permissions: 1 << 5,
  storage: 1 << 6,
  web_rtc: 1 << 7,
  wasm: 1 << 8,
  network: 1 << 9,
  vm: 1 << 10,
  artifact: 1 << 11,
  runtime: 1 << 12,
} as const;

export interface CaptureCategoryToggles {
  network: boolean;
  fingerprinting: boolean;
  sources: boolean;
  wasmVm: boolean;
}

export function buildCategoryMask(toggles: CaptureCategoryToggles): number {
  let mask = 0;
  if (toggles.network) {
    mask |= EVENT_CATEGORY_BITS.network | EVENT_CATEGORY_BITS.artifact;
  }
  if (toggles.fingerprinting) {
    mask |=
      EVENT_CATEGORY_BITS.canvas |
      EVENT_CATEGORY_BITS.web_gl |
      EVENT_CATEGORY_BITS.web_audio |
      EVENT_CATEGORY_BITS.navigator |
      EVENT_CATEGORY_BITS.permissions |
      EVENT_CATEGORY_BITS.storage |
      EVENT_CATEGORY_BITS.web_rtc |
      EVENT_CATEGORY_BITS.runtime;
  }
  if (toggles.sources) {
    mask |=
      EVENT_CATEGORY_BITS.artifact |
      EVENT_CATEGORY_BITS.runtime |
      EVENT_CATEGORY_BITS.wasm;
  }
  if (toggles.wasmVm) {
    mask |= EVENT_CATEGORY_BITS.wasm | EVENT_CATEGORY_BITS.vm;
  }
  return mask;
}

export interface CamoucatPreset {
  id: string;
  label: string;
  os: "windows" | "macos" | "linux";
  userAgent: string;
  platform: string;
  screenWidth: number;
  screenHeight: number;
  devicePixelRatio: number;
  hardwareConcurrency: number;
  timezone: string;
  locale: string;
  webglVendor: string;
  webglRenderer: string;
  proxyServer: string;
}

export const CAMOUCAT_PRESETS: CamoucatPreset[] = [
  {
    id: "win11-desktop-fhd",
    label: "Windows 11 Desktop (1920x1080 · RTX 3060)",
    os: "windows",
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
    platform: "Win32",
    screenWidth: 1920,
    screenHeight: 1080,
    devicePixelRatio: 1,
    hardwareConcurrency: 12,
    timezone: "America/New_York",
    locale: "en-US",
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer:
      "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    proxyServer: "",
  },
  {
    id: "win11-qhd-amd",
    label: "Windows 11 Workstation (2560x1440 · RX 7800 XT)",
    os: "windows",
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
    platform: "Win32",
    screenWidth: 2560,
    screenHeight: 1440,
    devicePixelRatio: 1.25,
    hardwareConcurrency: 16,
    timezone: "Europe/London",
    locale: "en-GB",
    webglVendor: "Google Inc. (AMD)",
    webglRenderer:
      "ANGLE (AMD, AMD Radeon RX 7800 XT Direct3D11 vs_5_0 ps_5_0, D3D11)",
    proxyServer: "",
  },
  {
    id: "win10-laptop-intel",
    label: "Windows 10 Laptop (1366x768 · Intel UHD)",
    os: "windows",
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
    platform: "Win32",
    screenWidth: 1366,
    screenHeight: 768,
    devicePixelRatio: 1,
    hardwareConcurrency: 8,
    timezone: "Asia/Ho_Chi_Minh",
    locale: "vi-VN",
    webglVendor: "Google Inc. (Intel)",
    webglRenderer:
      "ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    proxyServer: "",
  },
  {
    id: "macos-apple-silicon",
    label: "macOS 15 Apple Silicon (1512x982 · M3)",
    os: "macos",
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0",
    platform: "MacIntel",
    screenWidth: 1512,
    screenHeight: 982,
    devicePixelRatio: 2,
    hardwareConcurrency: 8,
    timezone: "America/Los_Angeles",
    locale: "en-US",
    webglVendor: "Apple",
    webglRenderer: "Apple M3",
    proxyServer: "",
  },
  {
    id: "linux-x64-mesa",
    label: "Linux x86_64 (1920x1080 · Mesa Intel)",
    os: "linux",
    userAgent:
      "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
    platform: "Linux x86_64",
    screenWidth: 1920,
    screenHeight: 1080,
    devicePixelRatio: 1,
    hardwareConcurrency: 8,
    timezone: "Europe/Berlin",
    locale: "de-DE",
    webglVendor: "Intel",
    webglRenderer: "Mesa Intel(R) Xe Graphics (TGL GT2)",
    proxyServer: "",
  },
];

export function buildCamoucatConfig(preset: CamoucatPreset): Record<string, unknown> {
  const [lang = "en", region = "US"] = preset.locale.split("-");
  const cfg: Record<string, unknown> = {
    "navigator.userAgent": preset.userAgent,
    "navigator.platform": preset.platform,
    "navigator.hardwareConcurrency": preset.hardwareConcurrency,
    "navigator.language": preset.locale,
    "navigator.languages": [preset.locale, lang],
    "locale:language": lang,
    "locale:region": region,
    "screen.width": preset.screenWidth,
    "screen.height": preset.screenHeight,
    "screen.availWidth": preset.screenWidth,
    "screen.availHeight": Math.max(0, preset.screenHeight - 40),
    "window.devicePixelRatio": preset.devicePixelRatio,
    timezone: preset.timezone,
    "webGl:vendor": preset.webglVendor,
    "webGl:renderer": preset.webglRenderer,
  };
  if (preset.proxyServer.trim()) {
    cfg.proxy = preset.proxyServer.trim();
  }
  return cfg;
}

export const FINGERPRINT_FAMILIES = [
  { id: "canvas", label: "Canvas 2D", color: "var(--accent-fg)" },
  { id: "web_gl", label: "WebGL / GPU", color: "var(--cyan)" },
  { id: "web_audio", label: "WebAudio", color: "var(--purple)" },
  { id: "navigator", label: "Navigator / Layout / Fonts", color: "var(--ok)" },
  { id: "permissions", label: "Permissions", color: "var(--warn)" },
  { id: "storage", label: "Storage", color: "var(--danger)" },
  { id: "web_rtc", label: "WebRTC", color: "var(--teal)" },
  { id: "runtime", label: "Runtime (Math / Intl / Date)", color: "var(--indigo)" },
] as const;
