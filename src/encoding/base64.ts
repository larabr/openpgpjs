/* OpenPGP radix-64/base64 string encoding/decoding
 * Copyright 2005 Herbert Hanewinkel, www.haneWIN.de
 * version 1.0, check www.haneWIN.de for the latest version
 *
 * This software is provided as-is, without express or implied warranty.
 * Permission to use, copy, modify, distribute or sell this software, with or
 * without fee, for any purpose and by any individual or organization, is hereby
 * granted, provided that the above copyright notice and this paragraph appear
 * in all copies. Distribution as a part of an application or binary must
 * include the above copyright notice in the documentation and/or other materials
 * provided with the application or distribution.
 */

/**
 * @module encoding/base64
 * @access private
 */

import { transform as streamTransform, type MaybeStream } from '@openpgp/web-stream-tools';
import { concatUint8Array, getNodeBuffer, stringToUint8Array, uint8ArrayToString } from '../util.ts';

/**
 * @param options
 * @param options.url - If true, the encoder outputs URL-safe base64 without padding
 */
function getEncoder({ url }: { url: boolean }): (buf: Uint8Array) => string {
  // @ts-expect-error native helper missing from TS lib, not yet available on all supported platforms
  if (Uint8Array.prototype.toBase64) {
    const options = url ? { alphabet: 'base64url', omitPadding: true } : {};
    // @ts-expect-error see above
    return buf => buf.toBase64(options);
  }
  const Buffer = getNodeBuffer();
  if (Buffer) {
    return buf => Buffer.from(buf).toString(url ? 'base64url' : 'base64');
  }
  return url ?
    buf => btoa(uint8ArrayToString(buf)).replace(/[+]/g, '-').replace(/[/]/g, '_').replace(/[=]/g, '') :
    buf => btoa(uint8ArrayToString(buf));
}

/**
 * @param options
 * @param options.url - If true, the decoder expects URL-safe base64 (padding is optional)
 */
function getDecoder({ url }: { url: boolean }): (str: string) => Uint8Array {
  // @ts-expect-error native helper missing from TS lib, not yet available on all supported platforms
  if (Uint8Array.fromBase64) {
    const options = { alphabet: url ? 'base64url' : 'base64' };
    // @ts-expect-error see above
    return str => Uint8Array.fromBase64(str, options);
  }
  const Buffer = getNodeBuffer();
  if (Buffer) {
    return str => {
      const b = Buffer.from(str, url ? 'base64url' : 'base64');
      return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
    };
  }
  return url ?
    str => stringToUint8Array(atob(str.replace(/-/g, '+').replace(/_/g, '/'))) :
    str => stringToUint8Array(atob(str));
}

/**
 * Convert binary data to radix-64, wrapped in lines of 64 characters (as needed for armoring).
 * The input may be a stream: the data is then encoded chunk by chunk, and a stream is returned.
 * For non-streamed data that does not need line wrapping, use `uint8ArrayToBase64` instead.
 * @param data - Binary data to convert
 * @returns Radix-64 version of the input.
 * @static
 */
export function encode<T extends MaybeStream<Uint8Array>>(data: T) {
  const encodeChunk = getEncoder({ url: false });
  const bytesPerLine = 48; // 64 chars per line * (3 bytes / 4 chars of base64).
  let remainder = new Uint8Array(); // trailing bytes not yet encoded, as they do not fill a full line
  return streamTransform(data, (value: Uint8Array) => {
    const bytes = concatUint8Array([remainder, value]);
    const length = bytes.length - (bytes.length % bytesPerLine);
    remainder = bytes.subarray(length) as Uint8Array<ArrayBuffer>;
    return encodeChunk(bytes.subarray(0, length)).replace(/.{64}/g, '$&\n');
  }, () => (remainder.length ? encodeChunk(remainder) + '\n' : ''));
}

/**
 * Convert radix-64 to binary data, ignoring whitespace (as found in armored data).
 * The input may be a stream: the data is then decoded chunk by chunk, and a stream is returned.
 * For non-streamed data, use `base64ToUint8Array` instead.
 * @param data - Radix-64 string to convert
 * @returns Binary version of the input.
 * @static
 */
export function decode<T extends MaybeStream<string>>(data: T) {
  const decodeChunk = getDecoder({ url: false });
  let remainder = ''; // trailing characters not yet decoded, as they do not form a full 4-char group
  return streamTransform(data, (value: string) => {
    const chars = remainder + value.replace(/[ \t\r\n]/g, '');
    const length = chars.length - (chars.length % 4);
    remainder = chars.substring(length);
    return decodeChunk(chars.substring(0, length));
  }, () => decodeChunk(remainder));
}

/**
 * Convert a base64 string to binary data.
 * @param base64 - Base64 string to convert
 * @param url - If true, input is expected to be URL-safe
 * @returns Binary version of the input.
 */
export function base64ToUint8Array(base64: string, url = false) {
  return getDecoder({ url })(base64);
}

/**
 * Convert binary data to a base64 string, without line wrapping.
 * @param bytes - Binary data to convert
 * @param url - If true, output is URL-safe
 * @returns Base64 version of the input.
 */
export function uint8ArrayToBase64(bytes: Uint8Array, url = false) {
  return getEncoder({ url })(bytes);
}
