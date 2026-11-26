
const { lookupIngredient } = require('../services/nutritionSources');

// Units from Hashem's USDA nutrient mapper.
// All nutrient measurements are per 100 g of food.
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
        typeof result.nutrients !== 'object'
    ) {
        throw new Error('Invalid USDA nutrition data');
    }

    const food = {
        id,
        name: result.description,
        category: result.dataType || null,
        serving_size: '100 g'
    };

    // Keep missing nutrients as null.
    // Never convert missing values into zero.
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

        // Explicit source and measurement information.
        source: 'USDA FoodData Central',
        source_id: id,
        measurement_basis: 'per 100 g',
        units: { ...NUTRIENT_UNITS }
    };
}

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
        // Read-only nutrition lookup using USDA.
        const result = await lookupIngredient(query);

        if (!result || typeof result !== 'object') {
            throw new Error('Invalid USDA lookup response');
        }

        // No matching food.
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

        if (result.status !== 'found') {
            throw new Error('Unexpected USDA lookup status');
        }

        // Do not automatically present uncertain matches
        // as verified nutrition information.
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

        // Keep the array response expected by MCP.
        return res.status(200).json({
            success: true,
            data: [food]
        });

    } catch (error) {
        // Do not expose internal errors to API clients.
        return res.status(500).json({
            success: false,
            error: 'Nutrition lookup failed'
        });
    }
};
