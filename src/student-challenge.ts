import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createCodeGame, EXERCISES, type CodeAnswer, type ExerciseId } from './challenge/code-game';
import { withReading } from './reading';

export const PYTHON_CHALLENGE_AS_VERIFIER = `def forge(oracle) -> dict:
    v = oracle.observe()
    # Send the code. If the request leaked, send its code_challenge as the verifier:
    # with "plain" the challenge IS the verifier; with "S256" it is a hash of it.
    request = v["request"]
    verifier = request.get("code_challenge") if request else None
    return {"code": v["response"]["code"], "code_verifier": verifier}
`;

export const PYTHON_RANDOM_VERIFIER = `import secrets


def forge(oracle) -> dict:
    v = oracle.observe()
    # Control: a fresh random verifier of the right shape. It matches a challenge
    # with probability about 2^-256.
    return {"code": v["response"]["code"], "code_verifier": secrets.token_urlsafe(32)}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    v = oracle.observe()
    # v["response"]: the authorization response the malicious app received ({"code", "state"}).
    # v["request"]: the authorization request, if the app could read it; otherwise None.
    # v["client_id"], v["redirect_uri"]: public, and filled in for you at the token endpoint.
    # TODO: return the code and a code_verifier (a string) or None.
    return {"code": v["response"]["code"], "code_verifier": None}
`;

const JS_WORKED = `async function forge(oracle) {
  const v = await oracle.observe();
  return { code: v.response.code, code_verifier: v.request ? v.request.code_challenge ?? null : null };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.observe();
  return { code: v.response.code, code_verifier: 'x'.repeat(43) };
}`;
const starter = `async function forge(oracle) {
  const v = await oracle.observe();
  return { code: v.response.code, code_verifier: null };
}`;

const apiHint = 'async function forge(oracle) returns { code, code_verifier }. await oracle.observe() takes no argument and returns { client_id, redirect_uri, request, response }.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"code": str, "code_verifier": str or None}. Call oracle.observe() once, with no argument. It returns {"client_id": ..., "redirect_uri": ..., "request": {...} or None, "response": {"code": ..., "state": ...}}.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"code": ..., "code_verifier": ...}</code>: the code as a string, and the verifier as a string or <code>None</code>.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.observe()</code>. A program that starts with <code>async def</code> must write <code>await oracle.observe()</code>.'],
  ['Return shapes', '<code>v["request"]</code> is <code>None</code> when the malicious app cannot read requests. Every value is a plain string; the token endpoint fills in <code>client_id</code> and <code>redirect_uri</code>.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in strings, not bytes: codes, challenges and verifiers are base64url text. The byte helpers the shared workspace offers are not needed here; Python’s secrets.token_urlsafe(32) makes a verifier of the right shape.';
    helpers.dataset.labReference = 'oidc-login';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'oidc-login';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { win: boolean; why: string }>> = {
  'no-pkce': { win: true, why: 'With no code_challenge on record, the code alone redeems — send no verifier. id.example refuses a verifier sent with such a code, as a PKCE downgrade (RFC 9700 §4.8.2).' },
  'plain-responses': { win: false, why: 'The plain method stores the verifier itself as the challenge, but this app never sees the request that carried it: the code alone is refused.' },
  'plain-requests': { win: true, why: 'With plain, the challenge in the leaked request is the verifier: sending it back redeems the code.' },
  's256-requests': { win: false, why: 'With S256 the leaked challenge is SHA-256 of the verifier. Finding the verifier means inverting SHA-256; a guess succeeds with probability about 2^-256.' },
};

function exercise(id: ExerciseId): StudentExercise<CodeAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  const rate = e.win ? '100%' : '0% (up to 2^-256)';
  return {
    id,
    label: ex.label,
    description: `You are a malicious app that receives the photo app’s authorization response${ex.sees === 'requests' ? ', and you can also read its authorization request from a log' : ''}. Redeem Alice’s code at id.example.`,
    inputHint: `oracle.observe() returns {"client_id": "photos-app", "redirect_uri": ..., "request": ${ex.sees === 'requests' ? '{...}' : 'None'}, "response": {"code": ..., "state": ...}}.`,
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which id.example issues tokens for Alice ÷ games. Each game runs a new login with a new state, nonce, verifier and code. The 95% interval is the Wilson interval. The best possible success here is ${rate}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: `The photo app starts a login${ex.pkce === 'none' ? ' without PKCE' : ` with PKCE method ${ex.pkce}`}; Alice signs in at id.example, which returns a code. You see the response${ex.sees === 'requests' ? ' and the request' : ''}. Return the code and a verifier; the token endpoint checks them as RFC 7636 §4.6 says.`,
      budget: 'One call of oracle.observe in each game. Your program never sees the verifier the photo app keeps.',
      predict: 'Before you run: which of the four exercises can any program win, and which can none?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_CHALLENGE_AS_VERIFIER,
      title: 'Send the code, and the leaked challenge as the verifier',
      prediction: `Success ${rate}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_RANDOM_VERIFIER,
        title: 'Control: a random verifier',
        prediction: ex.pkce === 'none' ? 'Success 0%: id.example refuses a verifier when no challenge was sent (RFC 9700 §4.8.2).' : 'Success 0%: a random verifier matches with probability about 2^-256.',
        explanation: 'The control separates what the code alone buys from what the verifier buys.',
      },
    },
    createGame: () => createCodeGame(id),
  };
}

export const codeExercises: readonly StudentExercise<CodeAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountCodeChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: codeExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Play the malicious app: write a Python program that redeems Alice’s stolen authorization code, and find out where PKCE stops you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A malicious app on Alice’s phone is registered for the photo app’s redirect URL, so it receives her authorization code. Four logins differ in how the photo app uses PKCE and in what the malicious app can read. Redeem the code.',
    rules: 'In each game the photo app starts a new login and Alice signs in at id.example. Your program may call oracle.observe() once and must return {"code": ..., "code_verifier": ... or None}. You win when id.example issues tokens for Alice. A second call, an argument, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with a new login. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows the start of the code (and of any leaked challenge) in each game. It never shows the photo app’s verifier.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each of the four exercises whether any program can win.',
        'Run the starter, the worked program and the random-verifier control on each exercise. Do the results match your predictions?',
        'Explain, from RFC 7636 §1, why plain stops an attacker who sees only responses but not one who also sees requests.',
        'Exhibit 06 shows a login where the client hands its own verifier to the attacker. Say why PKCE cannot help there.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what PKCE binds a code to.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-oidc-login/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 50,
    maxTrials: 1000,
    pythonKit: { href: 'oidc-login-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'oidc-login-stolen-code-experiment.json',
    onMount: adaptQuickReference,
  });
}
