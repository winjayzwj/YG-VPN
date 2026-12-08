import { Buffer } from "node:buffer";
import { crc32 } from "node:zlib";
import { readBodyTextLimited } from "./http.js";
import type { AppReleaseView, R2ReleaseBucket } from "./types.js";

export const windowsArchitectures = ["amd64", "arm64"] as const;
export const windowsChannelName = "YG-VPN-Windows-Channel.zip";
export const windowsManifestName = (version: string) => `YG-VPN-Windows-v${version}-release.json`;
export const windowsPackageName = (version: string, arch: string) => `YG-VPN-Windows-v${version}-${arch}.zip`;
const windowsVersion = /^(?:0|[1-9]\d{0,4})\.(?:0|[1-9]\d{0,4})\.(?:0|[1-9]\d{0,4})$/;
export type WindowsAssets = Record<typeof windowsArchitectures[number], { size: number; sha256: string }>;

export function parseWindowsAssets(text: string, version: string): WindowsAssets {
  const manifest = JSON.parse(text);
  if (!windowsVersion.test(version) || manifest?.platform !== "windows" || manifest.version !== version) {
    throw new Error("Windows 安装清单的平台或版本不匹配");
  }
  const assets = {} as WindowsAssets;
  for (const arch of windowsArchitectures) {
    const asset = manifest.assets?.[arch];
    if (!Number.isSafeInteger(asset?.size) || asset.size < 1 || asset.size > 512 * 1024 * 1024 ||
        typeof asset.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(asset.sha256)) {
      throw new Error(`Windows 安装清单缺少有效的 ${arch} SHA-256 或大小`);
    }
    assets[arch] = { size: asset.size, sha256: asset.sha256.toLowerCase() };
  }
  return assets;
}

export async function getWindowsAssets(bucket: R2ReleaseBucket, version: string): Promise<WindowsAssets> {
  const obj = await bucket.get(windowsManifestName(version));
  if (!obj?.body) throw new Error("请先上传对应版本的 Windows 双架构安装清单");
  const result = await readBodyTextLimited(obj.body, String(obj.size), 65535, {
    tooLarge: "Windows 安装清单过大", ioError: "读取 Windows 安装清单失败",
  });
  if (!result.ok) throw new Error(result.error);
  return parseWindowsAssets(result.text, version);
}

// Existing Windows installations read exactly one stored ZIP entry, release.json.
function zipReleaseJson(data: Buffer): Buffer {
  const name = Buffer.from("release.json");
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4); // version needed
  local.writeUInt16LE(33, 12); // DOS date: 1980-01-01
  local.writeUInt32LE(crc32(data), 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  local.copy(central, 6, 4, 30); // shared fields: version through extra-field length
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12);
  end.writeUInt32LE(local.length + name.length + data.length, 16);
  return Buffer.concat([local, name, data, central, name, end]);
}

export async function windowsChannelZip(bucket: R2ReleaseBucket, release: AppReleaseView | null): Promise<Buffer> {
  // v1.0.12 validates both metadata fields before comparing versions and retains
  // a cached forced update on HTTP errors. 0.0.0 clears it and cannot be installed.
  const unavailable = { size: 1, sha256: "0".repeat(64) };
  const assets = release ? await getWindowsAssets(bucket, release.version) : { amd64: unavailable, arm64: unavailable };
  return zipReleaseJson(Buffer.from(JSON.stringify({
    platform: "windows", version: release?.version ?? "0.0.0",
    notes: release?.releaseNotes ?? "", forceUpdate: release?.forceUpdate ?? false, assets,
  })));
}
