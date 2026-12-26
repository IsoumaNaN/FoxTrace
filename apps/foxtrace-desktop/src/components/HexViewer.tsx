import { useMemo } from "react";
import { decodeHex, formatHexDump } from "../lib/decoders";

interface HexViewerProps {
  hexString?: string | null;
  utf8Text?: string | null;
  bytes?: Uint8Array | null;
  maxBytes?: number;
}

export function HexViewer({ hexString, utf8Text, bytes, maxBytes = 32768 }: HexViewerProps) {
  const dump = useMemo(() => {
    try {
      if (bytes) {
        return formatHexDump(bytes, maxBytes);
      }
      if (hexString && hexString.trim().length > 0) {
        return formatHexDump(decodeHex(hexString), maxBytes);
      }
      if (utf8Text !== undefined && utf8Text !== null) {
        return formatHexDump(new TextEncoder().encode(utf8Text), maxBytes);
      }
      return "(empty buffer)";
    } catch (err) {
      return `Unable to format hex dump: ${err instanceof Error ? err.message : String(err)}`;
    }
  }, [bytes, hexString, utf8Text, maxBytes]);

  return <pre className="code-block mono">{dump}</pre>;
}
