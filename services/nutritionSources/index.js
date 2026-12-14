
/**
 * Ingredient nutrition lookup: name in, USDA nutrients and portion weights out.
 *
 * Search USDA -> rank candidates -> optional LLM tie-break -> load portions.
 *
 * Nutrient values only ever come from USDA.
 * The LLM may select a USDA record but cannot supply nutrient values.
 *
 * Ambiguous matches are returned as selectable candidates rather than
 * silently being treated as no match.
 *
 * Results are cached in memory to reduce repeated USDA API requests.
 */

const usdaClient = require('./usdaClient');
const { mapNutrients } = require('./nutrientMapper');
const { rankCandidates, pickCandidate } = require('./foodMatcher');
const logger = require('../../utils/logger');

const MAX_LLM_CANDIDATES = 8;
const MAX_REWRITTEN_SEARCHES = 3;
const CANDIDATES_PER_REWRITE = 4;

const MAX_AMBIGUOUS_CANDIDATES = 8;

// foodMatcher uses a confidence margin of 5.
// A difference of less than 5 is considered too close for
// confident automatic selection.
const AMBIGUITY_SCORE_WINDOW = 4;

const NOT_FOUND = Object.freeze({ status: 'not_found' });

const cache = new Map();

function cacheKey(name) {
  return String(name || '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Asks the LLM to select a candidate from USDA results.
 * The selected ID must exist in the candidate list.
 */
async function chooseWithLlm(name, foods, generate) {
  const candidates = foods.slice(0, MAX_LLM_CANDIDATES);

  const prompt = `You match a recipe ingredient to a food record from the USDA FoodData Central database.
Pick the ONE record that is the same food as the ingredient, in the form a home cook would buy for a recipe. Prefer the raw, unprepared food unless the ingredient names a processed form.
Answer with an fdcId from the list below, or null if none of them is this ingredient. Never answer with an id that is not in the list.

Ingredient: ${name}

Records:
${candidates.map((food) => `${food.fdcId}: ${food.description}`).join('\n')}

Return strict JSON only, no markdown: {"fdcId": number or null}`;

  try {
    const raw = await generate(prompt);
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');

    if (start === -1 || end <= start) return undefined;

    const answer = JSON.parse(raw.slice(start, end + 1));

    if (answer.fdcId === null) return null;

    return candidates.find(
      (food) => Number(food.fdcId) === Number(answer.fdcId)
    );
  } catch (error) {
    logger.warn('[nutritionSources] LLM tie-break skipped', {
      name,
      error: error.message,
    });

    return undefined;
  }
}

/**
 * Suggest alternative USDA search terms when the original
 * ingredient name produces no suitable match.
 */
async function suggestSearchTerms(name, generate) {
  const prompt = `The USDA FoodData Central database describes generic foods in its own style, head noun first.
Examples: ketchup is "catsup"; breadcrumbs is "bread crumbs dry plain"; caster sugar is "sugars granulated"; turmeric powder is "spices turmeric ground"; penne is "pasta dry enriched"; parmigiano-reggiano is "cheese parmesan hard".
Give up to ${MAX_REWRITTEN_SEARCHES} short search phrases likely to find the generic USDA record for this recipe ingredient. Most likely first.

Ingredient: ${name}

Return strict JSON only, no markdown: ["phrase", "phrase"]`;

  try {
    const raw = await generate(prompt);
    const start = raw.indexOf('[');
    const end = raw.lastIndexOf(']');

    if (start === -1 || end <= start) return [];

    const parsed = JSON.parse(raw.slice(start, end + 1));
    const terms = [];

    for (const entry of Array.isArray(parsed) ? parsed : []) {
      const term = typeof entry === 'string'
        ? cacheKey(entry)
        : '';

      if (
        term &&
        term !== cacheKey(name) &&
        !terms.includes(term)
      ) {
        terms.push(term);
      }
    }

    return terms.slice(0, MAX_REWRITTEN_SEARCHES);
  } catch (error) {
    logger.warn('[nutritionSources] search rewrite skipped', {
      name,
      error: error.message,
    });

    return [];
  }
}

/**
 * Search USDA again using alternative ingredient names.
 */
async function findByRewording(name, generate) {
  const terms = await suggestSearchTerms(name, generate);
  const pool = new Map();

  for (const term of terms) {
    try {
      const ranked = rankCandidates(
        term,
        await usdaClient.searchFoods(term)
      );

      for (const { food } of ranked.slice(0, CANDIDATES_PER_REWRITE)) {
        if (!pool.has(food.fdcId)) {
          pool.set(food.fdcId, food);
        }
      }
    } catch (error) {
      logger.warn('[nutritionSources] rewritten search failed', {
        name,
        term,
        reason: error.code,
      });
    }
  }

  if (!pool.size) return null;

  const chosen = await chooseWithLlm(
    name,
    [...pool.values()],
    generate
  );

  return chosen
    ? { food: chosen, confidence: 'llm' }
    : null;
}

/**
 * Load USDA portion information for a selected food.
 */
async function loadPortions(fdcId) {
  try {
    const food = await usdaClient.getFood(fdcId);

    return food?.foodPortions || [];
  } catch (error) {
    logger.warn('[nutritionSources] portions unavailable', {
      fdcId,
      error: error.message,
    });

    return [];
  }
}

/**
 * Build selectable candidates for ambiguous USDA searches.
 *
 * Only include records:
 * - Close to the top matching score
 * - Confirmed by the matcher as being about the ingredient
 * - With valid USDA IDs and descriptions
 *
 * Nutrients are included because the existing MCP tool
 * performs its ID selection on the returned backend rows.
 * It does not send the selected ID to a separate backend endpoint.
 *
 * The MCP tool can therefore display candidate IDs and names
 * initially, then retrieve the chosen row's nutrition values
 * when the user supplies an ID.
 */
function buildAmbiguousResult(name, foods) {
  const ranked = rankCandidates(name, foods);

  if (!ranked.length) return null;

  const bestScore = ranked[0].score;
  const candidates = [];
  const seenIds = new Set();

  for (const entry of ranked) {
    if (entry.score < bestScore - AMBIGUITY_SCORE_WINDOW) {
      break;
    }

    if (!entry.aboutIngredient) {
      continue;
    }

    const food = entry.food;
    const id = Number(food.fdcId);

    if (
      !Number.isSafeInteger(id) ||
      id <= 0 ||
      typeof food.description !== 'string' ||
      !food.description.trim() ||
      seenIds.has(id)
    ) {
      continue;
    }

    seenIds.add(id);

    candidates.push({
      fdcId: id,
      description: food.description,
      dataType: food.dataType || null,
      nutrients: mapNutrients(food.foodNutrients),
      foodPortions: [],
    });

    if (candidates.length >= MAX_AMBIGUOUS_CANDIDATES) {
      break;
    }
  }

  // A single uncertain candidate is not enough to establish
  // an ambiguous choice. Avoid promoting it to a verified result.
  if (candidates.length < 2) {
    return null;
  }

  return {
    status: 'ambiguous',
    candidates,
  };
}

/**
 * Look up nutritional information for one ingredient.
 *
 * Possible results:
 * - { status: 'found', ... }
 * - { status: 'ambiguous', candidates: [...] }
 * - { status: 'not_found' }
 * - { status: 'unavailable', reason: string }
 *
 * @param {string} name
 * @param {{generate?: (prompt: string) => Promise<string>}} options
 */
async function lookupIngredient(name, { generate = null } = {}) {
  const key = cacheKey(name);

  if (!key) {
    return { ...NOT_FOUND };
  }

  if (cache.has(key)) {
    return cache.get(key);
  }

  let foods;

  try {
    foods = await usdaClient.searchFoods(key);
  } catch (error) {
    logger.warn('[nutritionSources] USDA search failed', {
      name: key,
      reason: error.code,
    });

    return {
      status: 'unavailable',
      reason: error.code || 'unavailable',
    };
  }

  const typed = String(name)
    .replace(/\s+/g, ' ')
    .trim();

  let picked = pickCandidate(key, foods);

  if (picked && picked.confidence === 'low' && generate) {
    const ranked = rankCandidates(key, foods)
      .map((entry) => entry.food);

    const chosen = await chooseWithLlm(
      typed,
      ranked,
      generate
    );

    if (chosen === null) {
      picked = null;
    } else if (chosen) {
      picked = {
        food: chosen,
        confidence: 'llm',
      };
    }
  } else if (!picked && generate) {
    picked = await findByRewording(typed, generate);
  }

  // PR #23 reviewer fix:
  // Validate the selected USDA fdcId before returning or
  // caching the food. Invalid records must not be cached
  // so that a future request can retry.
  if (picked) {
    const rawFdcId = picked.food?.fdcId;

    const validIdType =
      typeof rawFdcId === 'number' ||
      (
        typeof rawFdcId === 'string' &&
        /^[0-9]+$/.test(rawFdcId)
      );

    const selectedFdcId = Number(rawFdcId);

    if (
      !validIdType ||
      !Number.isSafeInteger(selectedFdcId) ||
      selectedFdcId <= 0
    ) {
      logger.warn('[nutritionSources] Invalid USDA fdcId', {
        name: key,
        fdcId: rawFdcId,
      });

      // Do not cache this upstream data problem.
      return {
        status: 'unavailable',
        reason: 'invalid_fdc_id',
      };
    }
  }

  // Reviewer Issue 2:
  // Preserve plausible alternatives instead of returning
  // an empty response for ambiguous food searches.
  if (picked && picked.confidence === 'low') {
    const ambiguous = buildAmbiguousResult(key, foods);

    if (ambiguous) {
      cache.set(key, ambiguous);
      return ambiguous;
    }

    cache.set(key, { ...NOT_FOUND });
    return { ...NOT_FOUND };
  }

  if (!picked) {
    cache.set(key, { ...NOT_FOUND });
    return { ...NOT_FOUND };
  }

  const result = {
    status: 'found',
    confidence: picked.confidence,
    fdcId: Number(picked.food.fdcId),
    description: picked.food.description,
    dataType: picked.food.dataType,
    nutrients: mapNutrients(picked.food.foodNutrients),
    foodPortions: await loadPortions(picked.food.fdcId),
  };

  cache.set(key, result);

  return result;
}

module.exports = {
  lookupIngredient,
};
