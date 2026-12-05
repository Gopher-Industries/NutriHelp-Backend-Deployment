
const assert = require('node:assert/strict');
const proxyquire = require('proxyquire').noCallThru();

describe('BE-02 USDA Nutrition Lookup', () => {

  function setupMockLookup(mockResult, mockError = null) {
    let searchedName = null;

    const controller = proxyquire(
      '../../controller/foodDatabaseController',
      {
        '../services/nutritionSources': {
          async lookupIngredient(name) {
            searchedName = name;

            if (mockError) throw mockError;

            return mockResult;
          }
        }
      }
    );

    return {
      controller,
      getSearchedName: () => searchedName
    };
  }

  function createResponse() {
    return {
      statusCode: null,
      body: null,

      status(code) {
        this.statusCode = code;
        return this;
      },

      json(data) {
        this.body = data;
        return this;
      }
    };
  }

  function mockUsdaFood(overrides = {}) {
    return {
      status: 'found',
      confidence: 'high',
      fdcId: 102,
      description: 'Apple, raw',
      dataType: 'SR Legacy',

      nutrients: {
        calories: 52,
        protein: 0.3,
        fat: 0.2,
        carbohydrates: 14,
        fiber: 2.4,
        sugar: 10,
        sodium: 0.001,
        vitamin_a: null,
        vitamin_b: null,
        vitamin_c: 0.0046,
        vitamin_d: null
      },

      foodPortions: [],
      ...overrides
    };
  }

  // Test 1: USDA lookup is called instead of the food database.
  it('uses the USDA nutrition lookup service', async () => {
    const { controller, getSearchedName } =
      setupMockLookup(mockUsdaFood());

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(getSearchedName(), 'apple');
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.equal(res.body.data.length, 1);
    assert.equal(res.body.data[0].id, 102);
    assert.equal(res.body.data[0].name, 'Apple, raw');
  });

  // Test 2: No USDA match.
  it('returns an empty list when USDA finds no food', async () => {
    const { controller } = setupMockLookup({
      status: 'not_found'
    });

    const req = { query: { query: 'UnknownFood' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.deepEqual(res.body.data, []);
  });

  // Test 3: Unavailable upstream service.
  it('handles USDA service unavailability safely', async () => {
    const { controller } = setupMockLookup({
      status: 'unavailable',
      reason: 'unavailable'
    });

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 503);
    assert.equal(res.body.success, false);
    assert.equal(res.body.error, 'Nutrition lookup unavailable');
  });

  // Test 4: Rate limiting from USDA.
  it('handles USDA rate limiting safely', async () => {
    const { controller } = setupMockLookup({
      status: 'unavailable',
      reason: 'rate_limited'
    });

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 503);
    assert.equal(res.body.success, false);
    assert.equal(res.body.error, 'Nutrition lookup unavailable');
  });

  // Test 5: Missing search query.
  it('rejects a missing food query', async () => {
    const { controller, getSearchedName } =
      setupMockLookup(mockUsdaFood());

    const req = { query: {} };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 400);
    assert.equal(res.body.success, false);
    assert.equal(getSearchedName(), null);
  });

  // Test 6: Avoid presenting uncertain foods as correct.
  it('does not automatically return low-confidence matches', async () => {
    const uncertainFood = mockUsdaFood({
      confidence: 'low',
      description: 'Water convolvulus, raw'
    });

    const { controller } = setupMockLookup(uncertainFood);

    const req = { query: { query: 'water' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.deepEqual(res.body.data, []);
  });

  // Test 7: MCP-compatible values and metadata.
  it('returns numeric nutrients with source and unit metadata', async () => {
    const { controller } = setupMockLookup(mockUsdaFood());

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);

    const food = res.body.data[0];

    assert.equal(food.id, 102);
    assert.equal(food.name, 'Apple, raw');
    assert.equal(food.category, 'SR Legacy');
    assert.equal(food.serving_size, '100 g');

    assert.equal(food.calories, 52);
    assert.equal(food.protein, 0.3);
    assert.equal(food.fat, 0.2);
    assert.equal(food.carbohydrates, 14);
    assert.equal(food.fiber, 2.4);
    assert.equal(food.sodium, 0.001);
    assert.equal(food.vitamin_c, 0.0046);

    assert.equal(typeof food.calories, 'number');
    assert.equal(typeof food.sodium, 'number');

    assert.equal(food.source, 'USDA FoodData Central');
    assert.equal(food.source_id, 102);
    assert.equal(food.measurement_basis, 'per 100 g');

    assert.equal(food.units.calories, 'kcal');
    assert.equal(food.units.protein, 'g');
    assert.equal(food.units.sodium, 'g');
    assert.equal(food.units.vitamin_c, 'g');
  });

  // Test 8: Missing nutrients should remain null.
  it('preserves missing USDA nutrients as null', async () => {
    const { controller } = setupMockLookup(mockUsdaFood());

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    const food = res.body.data[0];

    assert.equal(food.vitamin_a, null);
    assert.equal(food.vitamin_b, null);
    assert.equal(food.vitamin_d, null);

    assert.notEqual(food.vitamin_a, 0);
  });

  // Test 9: Unexpected internal failures.
  it('does not expose internal errors to clients', async () => {
    const { controller } = setupMockLookup(
      null,
      new Error('Sensitive internal failure')
    );

    const req = { query: { query: 'apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 500);
    assert.equal(res.body.success, false);
    assert.equal(res.body.error, 'Nutrition lookup failed');

    assert.equal(
      JSON.stringify(res.body).includes('Sensitive internal failure'),
      false
    );
  });

});
