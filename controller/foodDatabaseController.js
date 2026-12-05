
const { lookupIngredient } = require('../services/nutritionSources');

// Units from the USDA nutrient mapper.
// Nutritional measurements are reported per 100 g of food.
const NUTRIENT_UNITS = {
    calories: 'kcal',
    protein: 'g',
    fat: 'g',
    carbohydrates: 'g',
    fiber: 'g',
    sugar: 'g',
    sodium: 'g',
    vitamin_a: 'g',
    vitamin_b: 'g',
    vitamin_c: 'g',
    vitamin_d: 'g'
};

/**
 * Convert a USDA lookup result into the response
 * format expected by the NutriHelp MCP nutrition tool.
 */
function formatUsdaFood(result) {
    const id = Number(result.fdcId);

    if (!Number.isSafeInteger(id) || id <= 0) {
        throw new Error('Invalid USDA food ID');
    }

    if (
        typeof result.description !== 'string' ||
        !result.description.trim()
    ) {
        throw new Error('Invalid USDA food description');
    }

    if (
        !result.nutrients ||
        typeof result.nutrients !== 'object' ||
        Array.isArray(result.nutrients)
    ) {
        throw new Error('Invalid USDA nutrition data');
    }

    const food = {
        id,
        name: result.description,
        category: result.dataType || null,
        serving_size: '100 g'
    };

    // Preserve missing nutrients as null.
    // Never substitute zero for an unknown value.
    for (const field of Object.keys(NUTRIENT_UNITS)) {
        const value = result.nutrients[field];

        if (value === null || value === undefined) {
            food[field] = null;
        } else if (
            typeof value === 'number' &&
            Number.isFinite(value)
        ) {
            food[field] = value;
        } else {
            throw new Error(`Invalid USDA nutrient: ${field}`);
        }
    }

    return {
        ...food,
        source: 'USDA FoodData Central',
        source_id: id,
        measurement_basis: 'per 100 g',
        units: { ...NUTRIENT_UNITS }
    };
}

/**
 * GET /api/fooddata/search?query=<food>
 *
 * Returns:
 * - An empty array for genuine no-match searches.
 * - One food for a confident match.
 * - Multiple plausible foods for ambiguous matches.
 * - HTTP 503 when the USDA service is unavailable.
 *
 * The API remains read-only.
 */
exports.searchFood = async (req, res) => {
    const query =
        typeof req.query?.query === 'string'
            ? req.query.query.trim()
            : '';

    if (!query) {
        return res.status(400).json({
            success: false,
            error: 'query param required'
        });
    }

    try {
        const result = await lookupIngredient(query);

        if (!result || typeof result !== 'object') {
            throw new Error('Invalid USDA lookup response');
        }

        // Genuine no-match result.
        if (result.status === 'not_found') {
            return res.status(200).json({
                success: true,
                data: []
            });
        }

        // USDA is temporarily unavailable or rate-limited.
        if (result.status === 'unavailable') {
            return res.status(503).json({
                success: false,
                error: 'Nutrition lookup unavailable'
            });
        }

        /**
         * Reviewer Issue 2:
         *
         * Preserve plausible candidates instead of returning
         * an empty array when USDA matches are ambiguous.
         *
         * Each candidate must have a numeric ID and nutrition
         * fields so the existing MCP tool can select a food
         * by ID from the response.
         */
        if (result.status === 'ambiguous') {
            if (
                !Array.isArray(result.candidates) ||
                result.candidates.length < 2
            ) {
                throw new Error('Invalid ambiguous USDA result');
            }

            const candidates = result.candidates.map(
                formatUsdaFood
            );

            return res.status(200).json({
                success: true,
                data: candidates
            });
        }

        if (result.status !== 'found') {
            throw new Error('Unexpected USDA lookup status');
        }

        // Never automatically present uncertain matches as
        // verified nutritional information.
        if (
            result.confidence !== 'high' &&
            result.confidence !== 'llm'
        ) {
            return res.status(200).json({
                success: true,
                data: []
            });
        }

        const food = formatUsdaFood(result);

        // Maintain the array response required by MCP.
        return res.status(200).json({
            success: true,
            data: [food]
        });

    } catch (error) {
        // Never expose internal errors to API clients.
        return res.status(500).json({
            success: false,
            error: 'Nutrition lookup failed'
        });
    }
};
