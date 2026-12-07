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
});
