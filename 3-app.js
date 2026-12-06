/* =============================================================
   Password Strength Lab
   A client-side password strength estimator.
   No network requests, no storage, no analytics.
   ============================================================= */
'use strict';

/* ------------------------- data ------------------------- */

const COMMON_PASSWORDS = [
  '123456','password','12345678','qwerty','123456789','12345','1234','111111','1234567','dragon',
  '123123','baseball','abc123','football','monkey','letmein','696969','shadow','master','666666',
  'qwertyuiop','123321','mustang','1234567890','michael','654321','superman','1qaz2wsx','7777777','121212',
  '000000','qazwsx','123qwe','killer','trustno1','jordan','jennifer','zxcvbnm','asdfgh','hunter',
  'buster','soccer','harley','batman','andrew','tigger','sunshine','iloveyou','charlie','robert',
  'thomas','hockey','ranger','daniel','starwars','klaster','112233','george','computer','michelle',
  'jessica','pepper','1111','zxcvbn','555555','11111111','131313','freedom','777777','pass',
  'maggie','159753','aaaaaa','ginger','princess','joshua','cheese','amanda','summer','ashley',
  'nicole','chelsea','biteme','matthew','access','yankees','987654321','dallas','austin','thunder',
  'taylor','matrix','mobilemail','monitor','montana','moon','mouse','movie','helpme','loveme',
  'secret','test','test123','admin','admin123','root','toor','guest','login','passw0rd',
  'p@ssword','password1','password123','qwerty123','1q2w3e4r','zaq12wsx','hello123','hello','welcome','welcome1',
  'changeme','default','letmein123','starwars1','football1','baseball1','soccer1','princess1','sunshine1','shadow1',
  'master1','michael1','jordan23','liverpool','arsenal','chelsea1','barcelona','realmadrid','manutd','egypt',
  'egypt123','cairo','cairo123','ahmed','ahmed123','mohamed','mohamed123','mohammed','ali','omar',
  'khaled','hassan','hussein','mostafa','mahmoud','ziad','zeyad','ziad123','01000000000','0123456789'
];

const COMMON_RANK = new Map(COMMON_PASSWORDS.map((p, i) => [p, i + 1]));

/* Rough English frequency list: earlier = more common, so cheaper to guess. */
const WORD_LIST = [
  'the','and','you','that','with','have','this','from','they','will','love','time','life','home','work',
  'world','money','water','light','night','day','sun','moon','star','fire','earth','wind','rain','snow',
  'cloud','tree','flower','garden','river','ocean','sea','mountain','road','city','country','friend',
  'family','mother','father','sister','brother','baby','girl','boy','man','woman','name','word','book',
  'page','story','game','play','music','song','dance','movie','phone','mail','email','job','school',
  'college','teacher','student','doctor','police','army','war','peace','king','queen','prince','gold',
  'silver','bank','market','shop','car','train','plane','boat','bike','horse','dog','cat','bird','fish',
  'lion','tiger','wolf','snake','bear','eagle','dragon','angel','devil','ghost','magic','power','strong',
  'super','mega','ultra','hero','ninja','chief','boss','user','demo','temp','backup','server','system',
  'network','internet','computer','laptop','mobile','camera','photo','video','audio','radio','secret',
  'hidden','private','public','safe','secure','trust','faith','hope','dream','soul','heart','mind','health',
  'happy','smile','sweet','honey','dear','forever','always','never','please','thanks','sorry','maybe',
  'true','false','first','last','best','top','new','old','good','bad','fast','slow','hot','cold','free',
  'open','close','start','stop','read','write','sing','build','create','delete','save','load','send',
  'click','type','press','look','think','know','learn','teach','help','need','want','like','hate','fear',
  'win','lose','fight','live','grow','change','stay','give','take','buy','sell','pay','cost','price',
  'cash','card','credit','tax','bill','rent','order','ship','box','bag','key','lock','door','gate','wall',
  'floor','roof','room','bed','chair','table','desk','lamp','clock','watch','ring','glass','paper','pen',
  'note','list','plan','idea','fact','truth','joke','fun','joy','pain','sad','angry','calm','cool','warm',
  'summer','winter','spring','autumn','morning','evening','today','tomorrow','yesterday','always','family',
  'doctor','engineer','hacker','security','network','server','linux','windows','google','github','python'
];
const WORD_RANK = new Map(WORD_LIST.map((w, i) => [w, i + 1]));

/* Keyboard rows and common walks, used to spot "qwerty"-style passwords. */
const KEYBOARD_WALKS = [
  'qwertyuiop','asdfghjkl','zxcvbnm','1234567890','qazwsx','wsxedc','edcrfv','rfvtgb','tgbyhn','yhnujm',
  '1qaz2wsx','2wsx3edc','poiuytrewq','lkjhgfdsa','mnbvcxz','0987654321','1q2w3e4r','zaq12wsx','qweasdzxc'
];

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';

const PASSPHRASE_WORDS = (
  'amber anchor arrow atlas autumn badger bamboo barrel beacon bishop blossom boulder bridge bronze ' +
  'cactus camera candle canyon carbon castle cedar cellar cherry cipher citrus clover cobalt comet ' +
  'compass copper coral cotton cricket crystal cypress dagger dawn desert dolphin drift ember engine ' +
  'fabric falcon feather fiddle flint forest fossil fountain galaxy garnet geyser ginger glacier ' +
  'granite harbor hazel helmet heron hollow indigo island ivory jasper jungle kettle keystone kestrel ' +
  'ladder lagoon lantern lattice lemon lilac linen lizard lobster lotus lumber magnet mango marble ' +
  'meadow melon meteor mirror mistletoe mosaic mustard nectar nickel nightingale nugget oasis obelisk ' +
  'ocean olive onyx opal orchard otter oyster paddle palace panther paprika parrot pebble pelican ' +
  'pepper pewter pilot pinecone plateau plum pocket pollen prairie prism pumpkin quarry quartz quiver ' +
  'rabbit radish raft raven reef rhubarb ribbon rocket rooster rosemary saffron salmon sapphire satellite ' +
  'shadow shell silver siren slate socket sparrow spindle spruce squash stellar summit sunset syrup ' +
  'tango teapot terrace thistle thunder timber toffee topaz tortoise trellis trumpet tulip turbine ' +
  'turquoise umbrella urchin valley velvet vinegar violet walnut warden wasp willow window winter ' +
  'wombat yacht zephyr zinnia'
).split(/\s+/).filter(Boolean);

/* ----------------------- helpers ----------------------- */

const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));

function charPool(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  return Math.max(pool, 1);
}

function leetToPlain(s) {
  return s
    .replace(/[0]/g, 'o')
    .replace(/[1!|]/g, 'l')
    .replace(/[3]/g, 'e')
    .replace(/[4@]/g, 'a')
    .replace(/[5$]/g, 's')
    .replace(/[7]/g, 't')
    .replace(/[8]/g, 'b')
    .replace(/[9]/g, 'g');
}

function caseFactor(sub) {
  if (/^[A-Z][a-z]*$/.test(sub)) return 2;
  if (/^[A-Z]+$/.test(sub)) return 2;
  return 1;
}

function isSequence(s) {
  if (s.length < 3) return false;
  for (const src of [ALPHABET, DIGITS]) {
    for (let i = 0; i + s.length <= src.length; i++) {
      if (src.slice(i, i + s.length) === s) return true;
    }
    const rev = src.split('').reverse().join('');
    for (let i = 0; i + s.length <= rev.length; i++) {
      if (rev.slice(i, i + s.length) === s) return true;
    }
  }
  return false;
}

function isKeyboardWalk(s) {
  if (s.length < 3) return false;
  return KEYBOARD_WALKS.some((w) => w.includes(s) || w.includes(s.split('').reverse().join('')));
}

function dateGuesses(s) {
  if (/^(19|20)\d{2}$/.test(s)) return 135 * 10;                 // a year
  if (/^\d{6}$/.test(s)) return 12 * 31 * 100;                    // ddmmyy
  if (/^\d{8}$/.test(s)) return 12 * 31 * 100;                    // ddmmyyyy / yyyymmdd
  if (/^\d{1,2}[./-]\d{1,2}[./-]\d{2,4}$/.test(s)) return 12 * 31 * 100;
  return 0;
}

/* Guesses needed for one candidate substring, given the patterns it matches. */
function patternCandidates(sub) {
  const lower = sub.toLowerCase();
  const out = [];
  const rank = COMMON_RANK.get(lower);
  if (rank) out.push({ guesses: rank * 8, kind: 'common', token: sub });

  const plain = leetToPlain(lower);
  const commonLeet = plain !== lower ? COMMON_RANK.get(plain) : undefined;
  if (commonLeet) out.push({ guesses: commonLeet * 8 * 4, kind: 'common', token: sub });

  const wrank = WORD_RANK.get(plain);
  if (wrank) {
    const leetCost = plain === lower ? 1 : 4;
    out.push({ guesses: wrank * 10 * caseFactor(sub) * leetCost, kind: 'word', token: sub });
  }

  if (/^(.)\1+$/.test(sub) && sub.length >= 3) {
    out.push({ guesses: charPool(sub) * sub.length, kind: 'repeat', token: sub });
  }
  if (isSequence(lower)) out.push({ guesses: 20 * sub.length, kind: 'sequence', token: sub });
  if (isKeyboardWalk(lower)) out.push({ guesses: 40 * sub.length, kind: 'keyboard', token: sub });

  const dg = dateGuesses(lower);
  if (dg) out.push({ guesses: dg, kind: 'date', token: sub });

  return out;
}

/* Dynamic programming: cheapest way to "cover" the password with patterns. */
function estimate(pw) {
  const n = pw.length;
  const pool = charPool(pw);
  const dp = new Array(n + 1).fill(Infinity);
  const back = new Array(n + 1).fill(null);
  dp[0] = 1;

  for (let i = 1; i <= n; i++) {
    dp[i] = dp[i - 1] * pool;
    back[i] = { from: i - 1, kind: 'brute' };

    for (let len = 2; len <= Math.min(i, 24); len++) {
      const j = i - len;
      const sub = pw.slice(j, i);
      for (const cand of patternCandidates(sub)) {
        const total = dp[j] * cand.guesses;
        if (total < dp[i]) {
          dp[i] = total;
          back[i] = { from: j, kind: cand.kind };
        }
      }
    }
  }

  const segments = [];
  for (let i = n; i > 0; ) {
    const step = back[i] || { from: i - 1, kind: 'brute' };
    segments.unshift({ text: pw.slice(step.from, i), kind: step.kind });
    i = step.from;
  }

  const guesses = clamp(dp[n], 1, 1e60);
  return { guesses, bits: Math.log2(guesses), pool, length: n, segments };
}

function scoreOf(bits) {
  if (bits < 28) return 0;
  if (bits < 36) return 1;
  if (bits < 60) return 2;
  if (bits < 90) return 3;
  return 4;
}

/* ------------------------- i18n ------------------------ */

const STRINGS = {
  en: {
    skip: 'Skip to content',
    title: 'How strong is that password, really?',
    lede: 'Type a password to see how many guesses an attacker needs, which patterns make it weak, and how long it would survive offline cracking. Everything runs in your browser: nothing is sent anywhere.',
    pwLabel: 'Password',
    show: 'Show',
    hide: 'Hide',
    startTyping: 'Start typing to see the analysis.',
    bits: 'Estimated entropy',
    guesses: 'Guesses to crack',
    length: 'Length',
    charset: 'Character pool',
    crackHead: 'Time to crack',
    crackHint: 'Same password, different attacker. The offline rows assume the attacker already has a copy of the hash.',
    weakHead: 'What weakens it',
    noIssues: 'No obvious patterns detected.',
    adviceHead: 'What to do instead',
    genHead: 'Generate a strong passphrase',
    genBtn: 'Generate',
    genHint: "Random words from a fixed list, chosen with your browser's cryptographic random generator. Long and easy to remember beats short and clever.",
    copy: 'Copy',
    copied: 'Copied',
    hashHead: 'Why the hash function matters',
    hashHint: 'Your password hashed locally with three algorithms. A fast hash such as MD5 gives an attacker billions of tries per second; that is why password storage needs slow, salted functions such as Argon2, scrypt or bcrypt.',
    privacyHead: 'Privacy',
    privacyBody: 'This page has no backend and makes no network requests. The password you type stays in this tab, and it is gone when you close it. Do not paste a real password into any strength checker you do not control, including this one if you downloaded it from someone else.',
    builtBy: 'Built by',
    license: 'MIT licence',
    scoreNames: ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'],
    offlineIn: (time) => `an offline attacker would need about ${time} to crack it`,
    offlineInstant: 'an offline attacker would crack it almost instantly',
    empty: '—',
    rates: [
      ['Throttled online attack (100 tries per hour)', 100 / 3600],
      ['Unthrottled online attack (10 tries per second)', 10],
      ['Offline attack, slow hash (bcrypt, 10k per second)', 1e4],
      ['Offline attack, fast hash (GPU, 10 billion per second)', 1e10],
      ['Offline attack, rented cluster (1 trillion per second)', 1e12]
    ],
    instantly: 'instantly',
    issues: {
      common: (t) => `"${t}" is one of the most used passwords on the internet.`,
      word: (t) => `"${t}" is a dictionary word, so it is guessed early in every wordlist attack.`,
      repeat: (t) => `"${t}" repeats the same character, which adds almost nothing.`,
      sequence: (t) => `"${t}" is a predictable sequence.`,
      keyboard: (t) => `"${t}" is a keyboard pattern, not random characters.`,
      date: (t) => `"${t}" looks like a date or a year, and those are guessed quickly.`,
      short: 'It is short. Length buys more strength than any symbol you add.',
      single: 'It uses only one character type, so the attacker searches a small space.',
      personal: 'It looks tied to a name or a number you use in public, such as a handle or a birth year.'
    },
    advice: {
      long: 'Aim for at least 16 characters, or four or more random words joined together.',
      random: 'Let a password manager generate and store it, so you never need to memorise a random string.',
      unique: 'Use a different password for every account. Reuse is how one breach becomes ten.',
      mfa: 'Turn on two-factor authentication, preferably an app or a hardware key rather than SMS.',
      passphrase: 'Prefer a passphrase you can remember: long, unusual, and not a quote or a lyric.'
    },
    genBitsLabel: (n, bits) => `${n} words · about ${bits} bits of entropy`,
    hashNote: 'shown truncated'
  },
  ar: {
    skip: 'تخطَّ إلى المحتوى',
    title: 'ما مدى قوة كلمة المرور هذه فعلاً؟',
    lede: 'اكتب كلمة مرور لترى عدد المحاولات التي يحتاجها المهاجم، وما الأنماط التي تضعفها، وكم ستصمد أمام كسر التجزئة دون اتصال. كل شيء يعمل داخل متصفحك: لا يُرسل أي شيء إلى أي مكان.',
    pwLabel: 'كلمة المرور',
    show: 'إظهار',
    hide: 'إخفاء',
    startTyping: 'ابدأ الكتابة لترى التحليل.',
    bits: 'الإنتروبيا التقديرية',
    guesses: 'عدد المحاولات للكسر',
    length: 'الطول',
    charset: 'حجم مجموعة الحروف',
    crackHead: 'الوقت اللازم للكسر',
    crackHint: 'نفس كلمة المرور أمام مهاجمين مختلفين. سيناريوهات التجزئة تفترض أن المهاجم يملك نسخة من الهاش.',
    weakHead: 'ما يضعفها',
    noIssues: 'لم تظهر أنماط ضعف واضحة.',
    adviceHead: 'ما الأفضل بدلاً منها',
    genHead: 'ولّد عبارة مرور قوية',
    genBtn: 'توليد',
    genHint: 'كلمات عشوائية من قائمة ثابتة، تُختار بمولّد الأرقام العشوائية الآمن في متصفحك. الطول مع سهولة التذكر أفضل من كلمة قصيرة وذكية.',
    copy: 'نسخ',
    copied: 'تم النسخ',
    hashHead: 'لماذا تهم دالة التجزئة',
    hashHint: 'كلمة مرورك تُجزَّأ محليًا بثلاث خوارزميات. التجزئة السريعة مثل MD5 تمنح المهاجم مليارات المحاولات في الثانية؛ ولهذا يلزم لتخزين كلمات المرور دوال بطيئة ومالحة مثل Argon2 أو scrypt أو bcrypt.',
    privacyHead: 'الخصوصية',
    privacyBody: 'هذه الصفحة بلا خادم ولا تجري أي طلب شبكة. كلمة المرور التي تكتبها تبقى في هذا التبويب وتختفي عند إغلاقه. لا تلصق كلمة مرور حقيقية في أي أداة قوة لا تتحكم فيها، بما فيها هذه إن حمّلتها من شخص آخر.',
    builtBy: 'من تنفيذ',
    license: 'رخصة MIT',
    scoreNames: ['ضعيفة جدًا', 'ضعيفة', 'مقبولة', 'قوية', 'قوية جدًا'],
    offlineIn: (time) => `المهاجم الذي يملك الهاش يحتاج نحو ${time} لكسرها`,
    offlineInstant: 'المهاجم الذي يملك الهاش يكسرها في لحظات',
    empty: '—',
    rates: [
      ['هجوم عبر الإنترنت مع تحديد المحاولات (100 محاولة/ساعة)', 100 / 3600],
      ['هجوم عبر الإنترنت بلا تحديد (10 محاولات/ثانية)', 10],
      ['هجوم على الهاش، دالة بطيئة (bcrypt، 10 آلاف/ثانية)', 1e4],
      ['هجوم على الهاش، دالة سريعة (كرت شاشة، 10 مليارات/ثانية)', 1e10],
      ['هجوم على الهاش، عنقود مستأجر (ترليون/ثانية)', 1e12]
    ],
    instantly: 'لحظات',
    issues: {
      common: (t) => `"${t}" من أكثر كلمات المرور استخدامًا على الإنترنت.`,
      word: (t) => `"${t}" كلمة من القاموس، فتُجرَّب مبكرًا في أي هجوم بالقوائم.`,
      repeat: (t) => `"${t}" تكرر الحرف نفسه، وهذا لا يضيف شيئًا تقريبًا.`,
      sequence: (t) => `"${t}" تسلسل متوقع.`,
      keyboard: (t) => `"${t}" نمط لوحة مفاتيح، لا حروف عشوائية.`,
      date: (t) => `"${t}" يشبه تاريخًا أو سنة، وهذه تُجرَّب بسرعة.`,
      short: 'قصيرة. الطول يمنح قوة أكبر من أي رمز تضيفه.',
      single: 'تستخدم نوع حروف واحدًا، فيبحث المهاجم في مساحة صغيرة.',
      personal: 'تبدو مرتبطة باسم أو رقم تستخدمه علنًا، مثل اسم المستخدم أو سنة الميلاد.'
    },
    advice: {
      long: 'استهدف 16 حرفًا على الأقل، أو أربع كلمات عشوائية أو أكثر مجموعة معًا.',
      random: 'دع مدير كلمات المرور يولّدها ويحفظها، حتى لا تحتاج لحفظ نص عشوائي.',
      unique: 'استخدم كلمة مرور مختلفة لكل حساب. إعادة الاستخدام هي التي تحوّل تسريبًا واحدًا إلى عشرة.',
      mfa: 'فعّل التحقق بخطوتين، ويفضل تطبيق أو مفتاح مادي بدلاً من رسالة SMS.',
      passphrase: 'الأفضل عبارة مرور تتذكرها: طويلة وغير مألوفة وليست اقتباسًا أو كلمات أغنية.'
    },
    genBitsLabel: (n, bits) => `${n} كلمات · نحو ${bits} بت من الإنتروبيا`,
    hashNote: 'معروضة مختصرة'
  }
};

let lang = 'en';
const t = () => STRINGS[lang];

/* --------------------- formatting ---------------------- */

function formatGuesses(g) {
  if (g < 1000) return String(Math.round(g));
  if (g < 1e6) return Math.round(g).toLocaleString('en-US');
  const exp = Math.floor(Math.log10(g));
  const mant = g / Math.pow(10, exp);
  return `${mant.toFixed(1)} × 10^${exp}`;
}

function formatDuration(seconds, L) {
  if (!isFinite(seconds) || seconds > 3.15e9) {
    return lang === 'ar' ? 'أكثر من قرن' : 'over a century';
  }
  if (seconds < 1) return L.instantly;
  const units = lang === 'ar'
    ? [['ثانية', 'ثوانٍ', 60], ['دقيقة', 'دقائق', 60], ['ساعة', 'ساعات', 24], ['يوم', 'أيام', 30], ['شهر', 'أشهر', 12], ['سنة', 'سنوات', 100]]
    : [['second', 'seconds', 60], ['minute', 'minutes', 60], ['hour', 'hours', 24], ['day', 'days', 30], ['month', 'months', 12], ['year', 'years', 100]];

  let value = seconds;
  for (let i = 0; i < units.length; i++) {
    const [one, many, next] = units[i];
    if (value < next || i === units.length - 1) {
      const rounded = value >= 10 ? Math.round(value) : Math.round(value * 10) / 10;
      const label = rounded === 1 ? one : many;
      return `${rounded.toLocaleString('en-US')} ${label}`;
    }
    value = value / next;
  }
  return L.instantly;
}

/* ------------------------ render ----------------------- */

const els = {
  pw: document.getElementById('pw'),
  toggle: document.getElementById('toggle'),
  meter: document.querySelector('.meter'),
  meterText: document.getElementById('meterText'),
  bits: document.getElementById('bits'),
  guesses: document.getElementById('guesses'),
  len: document.getElementById('len'),
  pool: document.getElementById('pool'),
  timesBody: document.getElementById('timesBody'),
  issues: document.getElementById('issues'),
  advice: document.getElementById('advice'),
  genBtn: document.getElementById('genBtn'),
  genOut: document.getElementById('genOut'),
  genBits: document.getElementById('genBits'),
  copyBtn: document.getElementById('copyBtn'),
  hashes: document.getElementById('hashes'),
  langBtn: document.getElementById('langBtn')
};

function buildIssues(result) {
  const L = t();
  const out = [];
  const seen = new Set();

  for (const seg of result.segments) {
    const key = `${seg.kind}:${seg.text}`;
    if (seg.kind === 'brute' || seen.has(key)) continue;
    seen.add(key);
    const fn = L.issues[seg.kind];
    if (fn) out.push(fn(seg.text));
  }

  if (result.length > 0 && result.length < 12) out.push(L.issues.short);

  const kinds = [/\d/.test(els.pw.value), /[a-z]/.test(els.pw.value), /[A-Z]/.test(els.pw.value), /[^A-Za-z0-9]/.test(els.pw.value)]
    .filter(Boolean).length;
  if (result.length > 0 && kinds <= 1) out.push(L.issues.single);

  return out;
}

function buildAdvice(result) {
  const L = t();
  const out = [];
  if (result.length < 16) out.push(L.advice.long);
  out.push(L.advice.random, L.advice.unique, L.advice.mfa);
  if (result.bits < 60) out.push(L.advice.passphrase);
  return out;
}

function render() {
  const L = t();
  const value = els.pw.value;

  if (!value) {
    els.meter.dataset.score = '';
    document.querySelectorAll('.meter .seg').forEach((s) => (s.style.background = ''));
    els.meterText.innerHTML = `<span>${L.startTyping}</span>`;
    els.bits.textContent = L.empty;
    els.guesses.textContent = L.empty;
    els.len.textContent = L.empty;
    els.pool.textContent = L.empty;
    els.timesBody.innerHTML = '';
    els.issues.innerHTML = `<li class="muted">${L.noIssues}</li>`;
    els.advice.innerHTML = '';
    els.hashes.innerHTML = '';
    return;
  }

  const result = estimate(value);
  const score = scoreOf(result.bits);
  const offlineSeconds = result.guesses / 1e10;

  els.meter.dataset.score = String(score);
  const offlineText = offlineSeconds < 1 ? L.offlineInstant : L.offlineIn(formatDuration(offlineSeconds, L));
  els.meterText.innerHTML = `<span class="label">${L.scoreNames[score]}</span> — ${offlineText}`;

  els.bits.textContent = `${result.bits.toFixed(1)} bits`;
  els.guesses.textContent = formatGuesses(result.guesses);
  els.len.textContent = String(result.length);
  els.pool.textContent = String(result.pool);

  els.timesBody.innerHTML = L.rates
    .map(([label, rate]) => {
      const secs = result.guesses / rate;
      const cls = secs < 3600 ? 'danger' : secs > 3.15e9 ? 'safe' : '';
      return `<tr><td>${label}</td><td class="${cls}">${formatDuration(secs, L)}</td></tr>`;
    })
    .join('');

  const issues = buildIssues(result);
  els.issues.innerHTML = issues.length
    ? issues.map((i) => `<li>${escapeHtml(i)}</li>`).join('')
    : `<li class="muted">${L.noIssues}</li>`;

  els.advice.innerHTML = buildAdvice(result).map((a) => `<li>${escapeHtml(a)}</li>`).join('');

  updateHashes(value);
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/* ----------------------- hashing ----------------------- */

function md5(str) {
  /* Compact, standard MD5 (RFC 1321). Present only to show how cheap a fast
     hash is to brute force; never use MD5 to store a password. */
  const bytes = new TextEncoder().encode(str);
  const bitLen = bytes.length * 8;

  const withOne = new Uint8Array(bytes.length + 1);
  withOne.set(bytes);
  withOne[bytes.length] = 0x80;
  const padded = Math.ceil((withOne.length + 8) / 64) * 64;

  const buf = new Uint8Array(padded);
  buf.set(withOne);
  const dv = new DataView(buf.buffer);
  dv.setUint32(padded - 8, bitLen >>> 0, true);
  dv.setUint32(padded - 4, Math.floor(bitLen / 4294967296) >>> 0, true);

  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  ];
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;

  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);

  for (let off = 0; off < padded; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true);

    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }

      F = (F + A + K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      const rot = (F << S[i]) | (F >>> (32 - S[i]));
      B = (B + rot) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true);
  odv.setUint32(4, b0, true);
  odv.setUint32(8, c0, true);
  odv.setUint32(12, d0, true);
  return Array.from(out).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha(algo, str) {
  const buf = await crypto.subtle.digest(algo, new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

let hashToken = 0;
async function updateHashes(value) {
  const myToken = ++hashToken;
  const L = t();
  const rows = [['MD5', md5(value)]];

  const paint = () => {
    els.hashes.innerHTML = rows
      .map(([alg, hex]) => `<div class="hash-row"><span class="alg">${alg}</span><span class="val">${hex.slice(0, 48)}… <em>(${L.hashNote})</em></span></div>`)
      .join('');
  };
  paint();

  try {
    const [sha1hex, sha256hex] = await Promise.all([sha('SHA-1', value), sha('SHA-256', value)]);
    if (myToken !== hashToken) return;
    rows.push(['SHA-1', sha1hex], ['SHA-256', sha256hex]);
    paint();
  } catch (e) {
    /* WebCrypto needs a secure context; MD5 still renders above. */
  }
}

/* --------------------- passphrase ---------------------- */

function randomInt(max) {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] % max;
}

function generatePassphrase() {
  const count = 6;
  const picked = [];
  while (picked.length < count) {
    const w = PASSPHRASE_WORDS[randomInt(PASSPHRASE_WORDS.length)];
    if (!picked.includes(w)) picked.push(w);
  }
  picked[randomInt(count)] = picked[randomInt(count)].replace(/^./, (c) => c.toUpperCase());
  const digits = String(randomInt(90) + 10);
  const sep = ['-', '.', '_'][randomInt(3)];
  const phrase = picked.join(sep) + sep + digits;
  const bits = Math.round(count * Math.log2(PASSPHRASE_WORDS.length) + Math.log2(90));
  els.genOut.textContent = phrase;
  els.genBits.textContent = t().genBitsLabel(count, bits);
  return phrase;
}

/* ------------------------ wiring ----------------------- */

els.pw.addEventListener('input', render);

els.toggle.addEventListener('click', () => {
  const showing = els.pw.type === 'text';
  els.pw.type = showing ? 'password' : 'text';
  els.toggle.textContent = showing ? t().show : t().hide;
  els.toggle.setAttribute('aria-pressed', String(!showing));
});

els.genBtn.addEventListener('click', generatePassphrase);

els.copyBtn.addEventListener('click', async () => {
  const text = els.genOut.textContent;
  if (!text || text === '—') return;
  try {
    await navigator.clipboard.writeText(text);
    const old = t().copy;
    els.copyBtn.textContent = t().copied;
    setTimeout(() => (els.copyBtn.textContent = old), 1400);
  } catch (e) { /* clipboard blocked: the phrase is visible to copy by hand */ }
});

function applyLang(next) {
  lang = next;
  const L = t();
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.dataset.i18n;
    if (L[key]) node.textContent = L[key];
  });
  els.pw.placeholder = lang === 'ar' ? 'اكتب أو الصق كلمة مرور…' : 'Type or paste a password…';
  els.toggle.textContent = els.pw.type === 'text' ? L.hide : L.show;
  els.langBtn.textContent = lang === 'ar' ? 'English' : 'العربية';
  els.copyBtn.textContent = L.copy;
  els.genBits.textContent = '';
  els.genOut.textContent = '—';
  try { localStorage.setItem('psl-lang', lang); } catch (e) { /* private mode */ }
  render();
}

els.langBtn.addEventListener('click', () => applyLang(lang === 'en' ? 'ar' : 'en'));

let saved = 'en';
try { saved = localStorage.getItem('psl-lang') || 'en'; } catch (e) { saved = 'en'; }
applyLang(saved === 'ar' ? 'ar' : 'en');
