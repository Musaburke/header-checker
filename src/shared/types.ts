// What the scanner worker sends back. Raw facts only; grading happens in shared/grade.ts.

export interface Hop {
  url: string;
  status: number;
  /** The address we checked before connecting. */
  address: string;
  location?: string;
}

export interface CookieFact {
  name: string;
  /** Attribute names and values as sent, with the cookie's value removed. */
  attributes: string[];
}

export interface HttpsRedirectFact {
  /** Did http://host/ end up on https:// ? null when the check could not run. */
  redirectsToHttps: boolean | null;
  status?: number;
  location?: string;
  note?: string;
  /** True when port 80 didn't answer in time: unknown, so it's flagged rather than passed. */
  timedOut?: boolean;
}

export interface ScanFacts {
  input: string;
  finalUrl: string;
  scannedAt: string;
  status: number;
  hops: Hop[];
  /** Response headers of the final hop, lower-case names, Set-Cookie excluded. */
  headers: Array<[string, string]>;
  cookies: CookieFact[];
  /** Content of <meta http-equiv="Content-Security-Policy"> in the first part of the HTML, if any. */
  metaCsp: string | null;
  httpsRedirect: HttpsRedirectFact;
  bytesRead: number;
  truncated: boolean;
}

export interface ScanError {
  error: string;
  /** Machine-readable reason, used by the UI and tests. */
  code:
    | "bad-input"
    | "bad-scheme"
    | "bad-port"
    | "credentials"
    | "blocked-host"
    | "blocked-address"
    | "dns-failed"
    | "too-many-redirects"
    | "timeout"
    | "fetch-failed"
    | "rate-limited"
    | "forbidden-origin"
    | "method";
}
