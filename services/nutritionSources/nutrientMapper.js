
/**
 * Maps USDA FoodData Central nutrient lists onto the nutrient columns of the
 * shared `ingredients` table.
 *
 * The table stores everything per 100 g, which is also USDA's basis, so no
 * rescaling is needed. Units differ though: the table holds sodium and the
 * vitamins in GRAMS (Butter's vitamin A is stored as 0.000684), while USDA
 * reports them in mg and µg. See technical_docs/usda-nutrition-design.md §4.
 *
 * A column is null when USDA has no figure. It is never zero-filled: a missing
 * value and a measured zero mean different things downstream.
 */

const COLUMN_SOURCES = {
  // Energy in kcal. Do not use nutrient 1062 (kJ).
  calories: { ids: [1008, 2047, 2048], factor: 1 },

  protein: { ids: [1003], factor: 1 },
  fat: { ids: [1004], factor: 1 },
  carbohydrates: { ids: [1005], factor: 1 },
  fiber: { ids: [1079], factor: 1 },
  sugar: { ids: [2000, 1063], factor: 1 },

  // Convert milligrams to grams.
  sodium: { ids: [1093], factor: 0.001 },

  // Convert micrograms to grams.
  vitamin_a: { ids: [1106], factor: 0.000001 },

  // Existing vitamin_b column corresponds to vitamin B12.
  vitamin_b: { ids: [1178], factor: 0.000001 },

  // Convert milligrams to grams.
  vitamin_c: { ids: [1162], factor: 0.001 },

  // Convert micrograms to grams.
  vitamin_d: { ids: [1114], factor: 0.000001 },
};

const NUTRIENT_COLUMNS = Object.freeze(Object.keys(COLUMN_SOURCES));

const CORE_COLUMNS = [
  'calories',
  'protein',
  'fat',
  'carbohydrates',
];

/**
 * USDA supplies nutrient data in two formats:
 *
 * Search result:
 *   { nutrientId, value }
 *
 * Food detail:
 *   { nutrient: { id }, amount }
 */
function readEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;

  const id = Number(entry.nutrientId ?? entry.nutrient?.id);
  const raw = entry.value ?? entry.amount;

  if (raw === null || raw === undefined || raw === '') return null;

  const value = Number(raw);

  if (!Number.isFinite(id) || !Number.isFinite(value)) return null;

  return { id, value };
}

/**
 * Remove floating-point precision noise from conversions.
 */
function tidy(value) {
  return Number(value.toPrecision(10));
}

/**
 * Maps USDA nutrient entries to NutriHelp nutrient fields.
 *
 * @param {Array<object>} foodNutrients
 * @returns {Record<string, number|null>}
 */
function mapNutrients(foodNutrients) {
  const byId = new Map();

  for (const entry of Array.isArray(foodNutrients) ? foodNutrients : []) {
    const parsed = readEntry(entry);

    if (parsed && !byId.has(parsed.id)) {
      byId.set(parsed.id, parsed.value);
    }
  }

  const mapped = {};

  for (const [column, { ids, factor }] of Object.entries(COLUMN_SOURCES)) {
    const id = ids.find((candidate) => byId.has(candidate));

    mapped[column] =
      id === undefined
        ? null
        : tidy(byId.get(id) * factor);
  }

  // Preserve the original implementation's whole-number calorie mapping.
  if (mapped.calories !== null) {
    mapped.calories = Math.round(mapped.calories);
  }

  return mapped;
}

/**
 * A usable record must include energy and the three main macronutrients.
 */
function hasCoreNutrients(mapped) {
  return CORE_COLUMNS.every((column) =>
    Number.isFinite(mapped?.[column])
  );
}

module.exports = {
  mapNutrients,
  hasCoreNutrients,
  NUTRIENT_COLUMNS,
};
