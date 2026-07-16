// URL 가디언 - 휴리스틱 기반 피싱/악성 URL 위험도 분석 엔진

const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly"];
const SUSPICIOUS_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "loan"];
const SUSPICIOUS_KEYWORDS = [
  "login", "verify", "secure", "account", "update", "bank", "confirm",
  "signin", "webscr", "wallet", "auth", "billing", "suspend", "unlock",
];
const POPULAR_BRANDS = [
  "google", "naver", "kakao", "daum", "facebook", "instagram", "apple",
  "microsoft", "paypal", "amazon", "netflix", "coupang", "toss",
];

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
    }
  }
  return dp[a.length][b.length];
}

function analyzeUrl(raw) {
  const checks = [];
  let score = 0;
  let parsed;

  const hasProtocol = /^https?:\/\//i.test(raw.trim());

  try {
    parsed = new URL(hasProtocol ? raw : `http://${raw}`);
  } catch (e) {
    return {
      score: 100,
      checks: [{ level: "bad", text: "URL 형식이 올바르지 않습니다." }],
    };
  }

  const host = parsed.hostname.toLowerCase();
  const full = raw.toLowerCase();

  // 1. HTTPS 여부 (프로토콜을 명시하지 않은 입력은 판단 불가로 별도 처리)
  if (parsed.protocol === "https:") {
    checks.push({ level: "ok", text: "HTTPS 프로토콜을 사용합니다." });
  } else if (hasProtocol) {
    score += 15;
    checks.push({ level: "warn", text: "HTTPS를 사용하지 않아 데이터가 암호화되지 않습니다." });
  } else {
    checks.push({
      level: "info",
      text: "프로토콜이 입력되지 않아 HTTPS 사용 여부를 확인할 수 없습니다. (예: https://... 형태로 입력)",
    });
  }

  // 2. IP 주소 직접 사용
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 30;
    checks.push({ level: "bad", text: "도메인 대신 IP 주소를 직접 사용합니다." });
  }

  // 3. '@' 기호 (URL 위장 기법)
  if (raw.includes("@")) {
    score += 25;
    checks.push({ level: "bad", text: "'@' 기호로 실제 목적지를 위장했을 가능성이 있습니다." });
  }

  // 4. URL 길이
  if (raw.length > 75) {
    score += 10;
    checks.push({ level: "warn", text: `URL 길이가 비정상적으로 깁니다 (${raw.length}자).` });
  }

  // 5. 서브도메인 개수
  const subCount = host.split(".").length - 2;
  if (subCount >= 3) {
    score += 15;
    checks.push({ level: "warn", text: `서브도메인이 과도하게 많습니다 (${subCount}개).` });
  }

  // 6. 하이픈 남용
  const hyphens = (host.match(/-/g) || []).length;
  if (hyphens >= 2) {
    score += 10;
    checks.push({ level: "warn", text: "도메인에 하이픈(-)이 과도하게 사용되었습니다." });
  }

  // 7. URL 단축 서비스
  if (SHORTENERS.some((s) => host.includes(s))) {
    score += 15;
    checks.push({ level: "warn", text: "URL 단축 서비스를 사용해 실제 목적지를 숨기고 있습니다." });
  }

  // 8. 의심스러운 TLD
  const tld = host.split(".").pop();
  if (SUSPICIOUS_TLDS.includes(tld)) {
    score += 20;
    checks.push({ level: "bad", text: `피싱에 자주 악용되는 최상위 도메인(.${tld})입니다.` });
  }

  // 9. 민감 키워드 포함
  const hitKeywords = SUSPICIOUS_KEYWORDS.filter((k) => full.includes(k));
  if (hitKeywords.length > 0) {
    score += Math.min(20, hitKeywords.length * 7);
    checks.push({
      level: "warn",
      text: `민감 키워드 포함: ${hitKeywords.join(", ")}`,
    });
  }

  // 10. 유명 브랜드 타이포스쿼팅 탐지
  const hostCore = host.replace(/^www\./, "").split(".")[0];
  for (const brand of POPULAR_BRANDS) {
    if (hostCore === brand) continue;
    if (hostCore.length < 3) continue; // 너무 짧은 문자열은 오탐 위험이 커서 제외
    const dist = levenshtein(hostCore, brand);
    if (dist > 0 && dist <= 2 && Math.abs(hostCore.length - brand.length) <= 2) {
      score += 25;
      checks.push({
        level: "bad",
        text: `'${brand}'와(과) 유사한 도메인명으로 타이포스쿼팅이 의심됩니다.`,
      });
      break;
    }
  }

  if (checks.every((c) => c.level === "ok")) {
    checks.push({ level: "ok", text: "특이 위험 패턴이 발견되지 않았습니다." });
  }

  return { score: Math.min(100, score), checks };
}

function renderResult(url) {
  const { score, checks } = analyzeUrl(url);
  const resultEl = document.getElementById("result");
  const ring = document.getElementById("risk-ring");
  const scoreEl = document.getElementById("risk-score");
  const labelEl = document.getElementById("risk-label");
  const descEl = document.getElementById("risk-desc");
  const listEl = document.getElementById("reason-list");

  resultEl.classList.remove("hidden");
  scoreEl.textContent = score;

  let color, label, desc;
  if (score >= 60) {
    color = "var(--danger)";
    label = "⚠️ 높은 위험 - 피싱/악성 의심";
    desc = "해당 URL 접속을 권장하지 않습니다. 개인정보 및 로그인 정보를 입력하지 마세요.";
  } else if (score >= 25) {
    color = "var(--warn)";
    label = "🟡 주의 필요";
    desc = "일부 의심스러운 특징이 발견되었습니다. 접속 전 출처를 다시 확인하세요.";
  } else {
    color = "var(--safe)";
    label = "✅ 안전 - 낮은 위험도";
    desc = "뚜렷한 위험 신호가 발견되지 않았습니다.";
  }

  ring.style.borderColor = color;
  labelEl.textContent = label;
  labelEl.style.color = color;
  descEl.textContent = desc;

  listEl.innerHTML = "";
  checks.forEach((c) => {
    const li = document.createElement("li");
    li.className = `flag-${c.level}`;
    const icon = c.level === "bad" ? "🔴" : c.level === "warn" ? "🟡" : c.level === "info" ? "🔵" : "🟢";
    li.textContent = `${icon} ${c.text}`;
    listEl.appendChild(li);
  });

  resultEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

document.getElementById("scan-btn").addEventListener("click", () => {
  const val = document.getElementById("url-input").value.trim();
  if (val) renderResult(val);
});

document.getElementById("url-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("scan-btn").click();
});

document.querySelectorAll(".chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("url-input").value = btn.dataset.url;
    renderResult(btn.dataset.url);
  });
});

// 공유 가능한 데모 링크: #demo=<url> 접속 시 자동으로 해당 URL을 검사해 보여줌
if (location.hash.startsWith("#demo=")) {
  const demoUrl = decodeURIComponent(location.hash.slice(6));
  document.getElementById("url-input").value = demoUrl;
  renderResult(demoUrl);
}
