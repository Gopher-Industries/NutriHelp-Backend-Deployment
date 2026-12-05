
const { expect } = require('chai');
const proxyquire = require('proxyquire').noCallThru();

describe('BE-02 Invalid USDA fdcId Regression Tests', () => {
  it('does not cache a missing fdcId and retries successfully', async () => {
    let searchCalls = 0;

    const invalidFood = {
      description: 'Peanuts, raw',
      foodNutrients: [],
    };

    const correctedFood = {
      fdcId: 31002,
      description: 'Peanuts, raw',
      foodNutrients: [],
    };

    const { lookupIngredient } = proxyquire(
      '../../services/nutritionSources',
      {
        './usdaClient': {
          searchFoods: async () => {
            searchCalls += 1;

            return [
              searchCalls === 1
                ? invalidFood
                : correctedFood,
            ];
          },
          getFood: async () => ({
            foodPortions: [],
          }),
        },
        './nutrientMapper': {
          mapNutrients: () => ({
            calories: 100,
          }),
        },
        './foodMatcher': {
          pickCandidate: (name, foods) => ({
            food: foods[0],
            confidence: 'high',
          }),
          rankCandidates: () => [],
        },
        '../../utils/logger': {
          warn: () => {},
        },
      }
    );

    const first = await lookupIngredient('peanuts');

    expect(first.status).to.equal('unavailable');
    expect(first.reason).to.equal('invalid_fdc_id');

    const second = await lookupIngredient('peanuts');

    expect(second.status).to.equal('found');
    expect(second.fdcId).to.equal(31002);

    // USDA must be searched again rather than using
    // the invalid cached response.
    expect(searchCalls).to.equal(2);
  });

  it('caches valid USDA results after a successful lookup', async () => {
    let searchCalls = 0;

    const validFood = {
      fdcId: 31003,
      description: 'Almonds, raw',
      foodNutrients: [],
    };

    const { lookupIngredient } = proxyquire(
      '../../services/nutritionSources',
      {
        './usdaClient': {
          searchFoods: async () => {
            searchCalls += 1;
            return [validFood];
          },
          getFood: async () => ({
            foodPortions: [],
          }),
        },
        './nutrientMapper': {
          mapNutrients: () => ({
            calories: 579,
          }),
        },
        './foodMatcher': {
          pickCandidate: (name, foods) => ({
            food: foods[0],
            confidence: 'high',
          }),
          rankCandidates: () => [],
        },
        '../../utils/logger': {
          warn: () => {},
        },
      }
    );

    const first = await lookupIngredient('almonds');
    const second = await lookupIngredient('almonds');

    expect(first.status).to.equal('found');
    expect(second.status).to.equal('found');
    expect(second.fdcId).to.equal(31003);

    // A valid result should only trigger one USDA search.
    expect(searchCalls).to.equal(1);
  });
});
