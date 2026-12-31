import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const RFC6749 = '10.17487/rfc6749';
const OIDC_CORE = 'https://openid.net/specs/openid-connect-core-1_0.html';
const RFC7636 = '10.17487/rfc7636';
const RFC7515 = '10.17487/rfc7515';
const SUN_BEZNOSOV = '10.1145/2382196.2382238';
const FETT = '10.1145/2976749.2978385';
const RFC9207 = '10.17487/rfc9207';
const RFC9700 = '10.17487/rfc9700';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [RFC6749]: 'RFC 6749 (OAuth 2.0)',
  [OIDC_CORE]: 'OpenID Connect Core 1.0',
  [RFC7636]: 'RFC 7636 (PKCE)',
  [RFC7515]: 'RFC 7515 (JWS)',
  [SUN_BEZNOSOV]: 'Sun and Beznosov (ACM CCS 2012)',
  [FETT]: 'Fett, Küsters and Schmitz (ACM CCS 2016)',
  [RFC9207]: 'RFC 9207 (issuer identification)',
  [RFC9700]: 'RFC 9700 (OAuth 2.0 Security BCP)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-flow': [
    { paper: RFC6749, why: 'Section 4.1 defines the authorization-code grant this exhibit runs: an authorization request and response through the browser, then the code exchanged at the token endpoint.' },
    { paper: OIDC_CORE, why: 'Section 3.1 adds the ID token to that flow, and Section 3.1.3.7 lists the checks a client makes on it, among them the signature, issuer, audience, expiry and nonce.' },
    { paper: RFC7636, why: 'Appendix B gives the S256 example the exhibit recomputes first: the challenge is BASE64URL(SHA-256(verifier)).' },
    { paper: RFC7515, why: 'Appendix A.3 is an ES256 example, which the unit tests verify; the exhibit’s ID tokens use the same compact serialization and the same R || S signature format.' },
  ],
  'panel-pkce': [
    { paper: RFC7636, why: 'Section 1 describes the interception of the code through a shared custom URI scheme, and two attackers: one who sees only responses, which the plain method stops, and one who also sees requests, which only S256 stops. Section 7.2 says plain SHOULD NOT be used.' },
  ],
  'panel-csrf': [
    { paper: RFC6749, why: 'Section 10.12: CSRF against the redirect URI injects the attacker’s own code, so that the client works with the attacker’s resources instead of the victim’s. The client must bind the request to the browser’s session, and should carry that value in state.' },
    { paper: SUN_BEZNOSOV, why: 'An empirical study of OAuth sign-in on real sites: relying parties that sent no state were open to session swapping, in which the victim is signed in under the attacker’s account.' },
    { paper: RFC9700, why: 'Section 2.1 lets PKCE, at a provider known to support it, or OpenID Connect’s nonce provide the CSRF protection that state provides — the three checks this exhibit switches.' },
  ],
  'panel-token': [
    { paper: OIDC_CORE, why: 'Section 3.1.3.7, ID token validation: the issuer must match exactly (item 2), the audience must contain the client’s id (item 3), the signature must verify (item 6), the time must be before exp (item 9) and the nonce must match the one sent (item 11). Item 6 lets a client that got the token straight from the token endpoint over TLS rely on TLS instead; a backend handed the token by an app cannot.' },
    { paper: RFC7515, why: 'The signature format checked here; an unsigned token with alg “none” is what a verifier that skips the signature check accepts.' },
  ],
  'panel-redirect': [
    { paper: RFC9700, why: 'Section 4.1.3: the provider must compare the requested redirect URI with the registered one by exact string matching, with one exception for the port of a localhost URI used by native apps.' },
  ],
  'panel-mixup': [
    { paper: FETT, why: 'Section 3.2, the IdP mix-up attack, found during their formal analysis of OAuth 2.0, including the variant that needs only a web attacker; their fix is to put the provider’s identity in the authorization response.' },
    { paper: RFC9207, why: 'Standardizes that fix: the provider adds an iss parameter to every authorization response, and the client compares it with the issuer it started the login with.' },
    { paper: RFC9700, why: 'Section 4.4.2 gives the two mix-up defences: issuer identification, or a distinct redirect URI for each provider.' },
  ],
  challenge: [
    { paper: RFC7636, why: 'Its server-side verification step: with a challenge on record, the token endpoint recomputes it from the verifier and compares. Section 1 gives the attacker the game plays, a malicious app that receives the code.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-flow': 'The login, step by step',
  'panel-pkce': 'PKCE: a stolen code',
  'panel-csrf': 'Login CSRF',
  'panel-token': 'ID token checks',
  'panel-redirect': 'Redirect URI matching',
  'panel-mixup': 'Mix-up',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
