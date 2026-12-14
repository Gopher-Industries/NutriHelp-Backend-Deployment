
const { expect } = require('chai');
const express = require('express');
const request = require('supertest');
const proxyquire = require('proxyquire').noCallThru();

// Mock USDA foods with different nutritional values.
// These are test fixtures, not live USDA records.
const mockFoods = [
  {
    fdcId: 31001,
    description: 'Apples, raw, Gala, with skin',
    dataType: 'SR Legacy',
    foodNutrients: [{ energy: 52 }],
  },
  {
    fdcId: 31002,
    description: 'Apples, raw, Fuji, with skin',
    dataType: 'SR Legacy',
    foodNutrients: [{ energy: 58 }],
  },
];

const nutrientMapper = {
  mapNutrients: (nutrients) => ({
    calories: nutrients?.[0]?.energy ?? null,
    protein: 0.3,
    fat: 0.2,
  }),
  hasCoreNutrients: (nutrients) =>
    typeof nutrients.calories === 'number',
};

function createTestApp() {
  // Load the actual matcher with a mocked nutrient mapper.
  const matcher = proxyquire(
    '../../services/nutritionSources/foodMatcher',
    {
      './nutrientMapper': nutrientMapper,
    }
  );

  // Use mock USDA data to avoid live API requests.
  const service = proxyquire(
    '../../services/nutritionSources/index',
    {
      './usdaClient': {
        searchFoods: async (query) =>
          query === 'apples' ? mockFoods : [],
        getFood: async () => null,
      },
      './nutrientMapper': nutrientMapper,
      './foodMatcher': matcher,
      '../../utils/logger': {
        warn: () => {},
      },
    }
  );

  // Test the actual controller against the mocked service.
  const controller = proxyquire(
    '../../controller/foodDatabaseController',
    {
      '../services/nutritionSources': service,
    }
  );

  const router = proxyquire('../../routes/fooddata', {
    '../controller/foodDatabaseController': controller,
  });

  const app = express();
  app.use('/api/fooddata', router);

  return { app, service };
}

describe('BE-02 Ambiguous USDA Food Selection', () => {
  it('preserves Gala and Fuji as ambiguous matches', async () => {
    const { service } = createTestApp();

    const result = await service.lookupIngredient('apples');

    expect(result.status).to.equal('ambiguous');
    expect(result.candidates).to.have.lengthOf(2);

    const ids = result.candidates.map((food) => food.fdcId);

    expect(ids).to.include(31001);
    expect(ids).to.include(31002);
  });

  it('returns candidate IDs and names through HTTP', async () => {
    const { app } = createTestApp();

    const response = await request(app)
      .get('/api/fooddata/search?query=apples');

    expect(response.status).to.equal(200);
    expect(response.body.success).to.equal(true);
    expect(response.body.data).to.have.lengthOf(2);

    for (const food of response.body.data) {
      expect(food.id).to.be.a('number');
      expect(food.name).to.be.a('string');
      expect(food.calories).to.be.a('number');
    }
  });

  it('exposes distinct nutrition values for selection by ID', async () => {
    const { app } = createTestApp();

    const response = await request(app)
      .get('/api/fooddata/search?query=apples');

    expect(response.status).to.equal(200);

    // The MCP handler selects from these rows by ID.
    // Verify that the backend supplies the correct row.
    const selected = response.body.data.find(
      (food) => food.id === 31002
    );

    expect(selected).to.exist;
    expect(selected.name).to.include('Fuji');
    expect(selected.calories).to.equal(58);
    expect(selected.source).to.equal('USDA FoodData Central');

    const gala = response.body.data.find(
      (food) => food.id === 31001
    );

    expect(gala).to.exist;
    expect(gala.calories).to.equal(52);
  });

  it('returns an empty list for a genuine no-match search', async () => {
    const { app } = createTestApp();

    const response = await request(app)
      .get('/api/fooddata/search?query=kumquat');

    expect(response.status).to.equal(200);
    expect(response.body).to.deep.equal({
      success: true,
      data: [],
    });
  });
});
