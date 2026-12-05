
/**
 * Ranks USDA search candidates against an ingredient name.
 *
 * USDA's relevance order cannot be trusted. Descriptions are
 * comma-separated, with the head noun usually appearing first.
 *
 * Matching must also respect explicit "with" and "without"
 * requirements to avoid returning contradictory foods.
 */
const { mapNutrients, hasCoreNutrients } = require('./nutrientMapper');

const STOPWORDS = new Set([
  'and',
  'or',
  'with',
  'without',
  'of',
  'the',
  'a',
  'an',
  'in',
  'for',
  'to',
]);

const NEUTRAL = new Set([
  'raw',
  'fresh',
  'whole',
  'table',
  'plain',
  'regular',
  'commercial',
  'average',
  'year',
  'round',
  'ripe',
  'mature',
  'uncooked',
  'unprepared',
  'all',
  'leaf',
]);

const PROCESSED = new Set([
  'canned',
  'frozen',
  'cooked',
  'boiled',
  'fried',
  'roasted',
  'baked',
  'grilled',
  'braised',
  'stewed',
  'dried',
  'dehydrated',
  'powder',
  'juice',
  'sauce',
  'soup',
  'paste',
  'puree',
  'pickled',
  'smoked',
  'cured',
  'sweetened',
  'babyfood',
  'mix',
  'snack',
  'restaurant',
  'product',
  'imitation',
  'substitute',
]);

const CATEGORY_HEADINGS = new Set([
  'spice',
  'beverage',
  'nut',
  'seed',
  'fish',
  'mollusk',
  'crustacean',
  'cereal',
  'sweetener',
  'candy',
  'snack',
  'legume',
]);

const CONFIDENT_MARGIN = 5;
const HEAD_BONUS = 25;

function singular(word) {
  if (word === 'leaves') return 'leaf';

  if (word.length > 4 && word.endsWith('ies')) {
    return `${word.slice(0, -3)}y`;
  }

  if (word.length > 4 && word.endsWith('oes')) {
    return word.slice(0, -2);
  }

  if (word.length > 3 && word.endsWith('s') && !word.endsWith('ss')) {
    return word.slice(0, -1);
  }

  return word;
}

function tokens(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z]+/g, ' ')
    .split(' ')
    .filter((word) => word && !STOPWORDS.has(word))
    .map(singular);
}

/**
 * Extract explicit with/without qualifiers.
 *
 * Examples:
 * "apples with skin"         -> Map { skin: with }
 * "apples without skin"      -> Map { skin: without }
 * "peanuts with added salt"  -> Map { salt: with }
 * "peanuts without salt"     -> Map { salt: without }
 *
 * These qualifiers are checked separately because the
 * regular ranking tokenizer removes stopwords.
 */
function extractQualifiers(text) {
  const qualifiers = new Map();

  // Handle optional words such as "the" and "added".
  const pattern = /\b(without|with)\s+(?:(?:the|added)\s+)*([a-z]+)\b/g;
  const normalized = String(text || '').toLowerCase();

  for (const match of normalized.matchAll(pattern)) {
    const qualifier = match[1];
    const part = singular(match[2]);

    qualifiers.set(part, qualifier);
  }

  return qualifiers;
}

/**
 * Reject foods that directly contradict an explicit
 * requirement in the user's query.
 *
 * This does not reject foods when the description simply
 * omits the qualifier. Only known contradictions are rejected.
 */
function hasContradictoryQualifiers(query, description) {
  const requested = extractQualifiers(query);
  const described = extractQualifiers(description);

  for (const [part, requirement] of requested) {
    if (
      described.has(part) &&
      described.get(part) !== requirement
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether a USDA record is actually about
 * the requested ingredient.
 */
function isAboutIngredient(wanted, description) {
  const segments = String(description || '')
    .replace(/\([^)]*\)/g, ' ')
    .split(',')
    .map((segment) => tokens(segment))
    .filter((segment) => segment.length);

  while (
    segments.length > 1 &&
    segments[0].every((word) => CATEGORY_HEADINGS.has(word))
  ) {
    segments.shift();
  }

  const head = (segments[0] || []).filter(
    (word) => !NEUTRAL.has(word) && word !== 'product'
  );

  return (
    head.length > 0 &&
    head.every((word) => wanted.has(word))
  );
}

function scoreCandidate(queryTokens, food) {
  const described = tokens(food.description);
  const wanted = new Set(queryTokens);

  let positionSum = 0;

  for (const token of wanted) {
    const index = described.indexOf(token);

    if (index === -1) return null;

    positionSum += index;
  }

  let score = 100 - 4 * positionSum;

  for (const word of new Set(described)) {
    if (wanted.has(word)) continue;

    if (PROCESSED.has(word)) {
      score -= 15;
    } else if (!NEUTRAL.has(word)) {
      score -= 2;
    }
  }

  if (described.includes('raw')) score += 6;
  if (described.includes('whole')) score += 3;

  if (food.dataType === 'SR Legacy') {
    score += 3;
  }

  const aboutIngredient = isAboutIngredient(
    wanted,
    food.description
  );

  if (aboutIngredient) {
    score += HEAD_BONUS;
  }

  return { score, aboutIngredient };
}

/**
 * Returns usable USDA candidates, sorted from best to worst.
 *
 * Explicit with/without contradictions are excluded
 * before any scoring or automatic selection.
 */
function rankCandidates(name, foods) {
  const queryTokens = tokens(name);

  if (!queryTokens.length || !Array.isArray(foods)) {
    return [];
  }

  return foods
    .filter(
      (food) =>
        food &&
        !hasContradictoryQualifiers(
          name,
          food.description
        ) &&
        hasCoreNutrients(mapNutrients(food.foodNutrients))
    )
    .map((food) => ({
      food,
      ...scoreCandidate(queryTokens, food),
    }))
    .filter((entry) => Number.isFinite(entry.score))
    .sort((a, b) => b.score - a.score);
}

/**
 * Selects the best candidate and reports match confidence.
 */
function pickCandidate(name, foods) {
  const ranked = rankCandidates(name, foods);

  if (!ranked.length) {
    return null;
  }

  const [best, runnerUp] = ranked;

  const clear =
    !runnerUp ||
    best.score - runnerUp.score >= CONFIDENT_MARGIN;

  const confident = clear && best.aboutIngredient;

  return {
    food: best.food,
    score: best.score,
    confidence: confident ? 'high' : 'low',
  };
}

module.exports = {
  rankCandidates,
  pickCandidate,
  tokens,
};
