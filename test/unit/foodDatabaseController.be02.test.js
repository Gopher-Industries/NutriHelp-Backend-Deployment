
const assert = require('node:assert/strict');
const proxyquire = require('proxyquire').noCallThru();

describe('BE-02 Nutrition Lookup', () => {

  // Create a fake database for testing
  function setupMockDatabase(mockData, mockError = null) {
    let tableName;

    const query = {
      select() {
        return this;
      },
      ilike() {
        return this;
      },
      async limit() {
        return {
          data: mockData,
          error: mockError
        };
      }
    };

    // Replace the real database with a mock
    const controller = proxyquire(
      '../../controller/foodDatabaseController',
      {
        '../dbConnection': {
          from(name) {
            tableName = name;
            return query;
          }
        }
      }
    );

    return {
      controller,
      getTableName: () => tableName
    };
  }

  // Create a fake HTTP response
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

  // Test 1: Correct database table
  it('searches the correct food database table', async () => {
    const { controller, getTableName } = setupMockDatabase([
      { id: 1, name: 'Apple' }
    ]);

    const req = { query: { query: 'Apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(getTableName(), 'food_database');
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.data[0].name, 'Apple');
  });

  // Test 2: No matching foods
  it('returns an empty list when no food matches', async () => {
    const { controller } = setupMockDatabase([]);

    const req = { query: { query: 'UnknownFood' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.deepEqual(res.body.data, []);
  });

  // Test 3: Multiple matching foods
  it('returns multiple matching foods', async () => {
    const { controller } = setupMockDatabase([
      { id: 1, name: 'Green Apple' },
      { id: 2, name: 'Red Apple' }
    ]);

    const req = { query: { query: 'Apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.equal(res.body.data.length, 2);

    // Check food names
    assert.equal(res.body.data[0].name, 'Green Apple');
    assert.equal(res.body.data[1].name, 'Red Apple');

    // Check that food IDs are preserved as numbers
    assert.equal(res.body.data[0].id, 1);
    assert.equal(res.body.data[1].id, 2);
    assert.equal(typeof res.body.data[0].id, 'number');
    assert.equal(typeof res.body.data[1].id, 'number');
  });

  // Test 4: Database error handling
  it('returns an error response when the database fails', async () => {
    const mockError = new Error('Mock database failure');

    const { controller } = setupMockDatabase(
      null,
      mockError
    );

    const req = { query: { query: 'Apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 500);
    assert.equal(res.body.success, false);
    assert.equal(res.body.error, 'Nutrition lookup failed');
assert.notEqual(res.body.error, 'Mock database failure');
  });

  // Test 5: Nutrition fields and missing values
  it('preserves MCP nutrition fields and null values', async () => {
    const mockFood = {
      id: 1,
      name: 'Apple',
      category: null,
      calories: null,
      carbohydrates: null,
      protein: null,
      serving_size: null
    };

    const { controller } = setupMockDatabase([mockFood]);

    const req = { query: { query: 'Apple' } };
    const res = createResponse();

    await controller.searchFood(req, res);

    assert.equal(res.statusCode, 200);
    assert.equal(res.body.success, true);
    assert.equal(res.body.data[0].name, 'Apple');
    assert.equal(res.body.data[0].category, null);
    assert.equal(res.body.data[0].calories, null);
    assert.equal(res.body.data[0].carbohydrates, null);
    assert.equal(res.body.data[0].protein, null);
    assert.equal(res.body.data[0].serving_size, null);
  });

});
