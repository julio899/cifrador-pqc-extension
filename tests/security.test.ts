import { describe, expect, it } from 'vitest';
import {
  isAutoFillPermittedForOrigin,
  verifyContentSenderOrigin,
} from '../src/background/origin-guard.js';

function makeSender(
  tabUrl: string,
  origin?: string,
  frameId = 0,
): chrome.runtime.MessageSender {
  return {
    id: 'test-ext-id',
    tab: { url: tabUrl } as chrome.tabs.Tab,
    origin,
    frameId,
  };
}

describe('Origin Guard & Anti-Phishing Policy', () => {
  it('allows exact HTTPS origin on top-level frame', () => {
    const res = verifyContentSenderOrigin(
      makeSender('https://github.com/login', 'https://github.com', 0),
      true,
      [],
    );
    expect(res.allowed).toBe(true);
    expect(res.origin).toBe('https://github.com');
    expect(isAutoFillPermittedForOrigin(res, true, true)).toBe(true);
  });

  it('blocks cross-origin iframe', () => {
    const res = verifyContentSenderOrigin(
      makeSender('https://github.com/login', 'https://evil-tracker.com', 42),
      true,
      [],
    );
    expect(res.allowed).toBe(false);
    expect(isAutoFillPermittedForOrigin(res, true, true)).toBe(false);
  });

  it('blocks autofill auto-mode on plain HTTP when strictHttpsAutoFill is true', () => {
    const res = verifyContentSenderOrigin(
      makeSender('http://insecure-portal.com/login', 'http://insecure-portal.com', 0),
      true,
      [],
    );
    expect(res.isHttps).toBe(false);
    expect(isAutoFillPermittedForOrigin(res, true, true)).toBe(false);
  });

  it('allows localhost for development testing', () => {
    const res = verifyContentSenderOrigin(
      makeSender('http://localhost:3000/login', 'http://localhost:3000', 0),
      true,
      [],
    );
    expect(res.allowed).toBe(true);
    expect(res.isLocalhost).toBe(true);
    expect(isAutoFillPermittedForOrigin(res, true, true)).toBe(true);
  });

  it('blocks excluded origins', () => {
    const res = verifyContentSenderOrigin(
      makeSender('https://excluded.example.com/login', 'https://excluded.example.com', 0),
      true,
      ['https://excluded.example.com'],
    );
    expect(res.allowed).toBe(false);
  });

  it('blocks opaque null, file, blob, data, and extension sender.origin values instead of bypassing', () => {
    for (const badOrigin of [
      'null',
      'file://',
      'blob:https://github.com/1234',
      'data:text/html,evil',
      'chrome-extension://other-ext-id',
      '',
    ]) {
      const res = verifyContentSenderOrigin(
        makeSender('https://github.com/login', badOrigin, 0),
        true,
        [],
      );
      expect(res.allowed).toBe(false);
    }
  });

  it('blocks any non-zero or missing frameId even for same-origin iframes', () => {
    const sameOriginIframe = verifyContentSenderOrigin(
      makeSender('https://github.com/login', 'https://github.com', 1),
      true,
      [],
    );
    expect(sameOriginIframe.allowed).toBe(false);

    const missingFrameId = verifyContentSenderOrigin(
      {
        id: 'test-ext-id',
        tab: { url: 'https://github.com/login' } as chrome.tabs.Tab,
        origin: 'https://github.com',
      },
      true,
      [],
    );
    expect(missingFrameId.allowed).toBe(false);
  });

  it('blocks mismatched sender.url and dangerous or credentialed tab URLs', () => {
    const urlMismatch = verifyContentSenderOrigin(
      {
        id: 'test-ext-id',
        tab: { url: 'https://github.com/login' } as chrome.tabs.Tab,
        origin: 'https://github.com',
        url: 'https://evil.example/frame.html',
        frameId: 0,
      },
      true,
      [],
    );
    expect(urlMismatch.allowed).toBe(false);

    for (const badTab of [
      'about:blank',
      'blob:https://github.com/uuid',
      'data:text/html,hi',
      'file:///etc/passwd',
      'javascript:alert(1)',
      'https://user:pass@github.com/login',
    ]) {
      const res = verifyContentSenderOrigin(makeSender(badTab, undefined, 0), true, []);
      expect(res.allowed).toBe(false);
    }
  });

  it('normalizes punycode IDNs and default ports while isolating http vs https and similar domains', () => {
    const defaultPort = verifyContentSenderOrigin(
      makeSender('https://github.com:443/login', 'https://github.com', 0),
      true,
      [],
    );
    expect(defaultPort.allowed).toBe(true);
    expect(defaultPort.origin).toBe('https://github.com');

    const idn = verifyContentSenderOrigin(
      makeSender('https://münchen.de/login', 'https://xn--mnchen-3ya.de', 0),
      true,
      [],
    );
    expect(idn.allowed).toBe(true);
    expect(idn.origin).toBe('https://xn--mnchen-3ya.de');

    const evilSuffix = verifyContentSenderOrigin(
      makeSender('https://evil-bank.com/login', 'https://evil-bank.com', 0),
      true,
      [],
    );
    expect(evilSuffix.origin).not.toBe('https://bank.com');
  });
});
