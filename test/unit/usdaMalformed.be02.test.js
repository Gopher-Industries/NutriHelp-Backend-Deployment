
const { expect } = require('chai');
const proxyquire = require('proxyquire').noCallThru();

/**
 * Create a fresh nutrition service with mocked USDA HTTP responses.
 * No real USDA API requests or database connections are made.
 */
function createLookup(responses) {
  let searchCalls = 0;

  const axiosStub = {
    get: async (url) => {
      if (url.includes('/foods/search')) {
        const response = responses[searchCalls++];

        if (!response) {
          throw new Error('Unexpected USDA search request');
        }

        return { data: response };
      }

      if (/\/food\/\d+$/.test(url)) {
        return {
          data: {
            fdcId: 171688,
            foodPortions: [],
          },
        };
      }

      throw new Error('Unexpected USDA URL');
    },
  };

  const loggerStub = {
    warn: () => {},
  };

  const usdaClient = proxyquire(
    '../../services/nutritionSources/usdaClient',
    {
      axios: axiosStub,
      '../../utils/logger': loggerStub,
    }
  );

  const nutrientMapper = {
    mapNutrients: () => ({
      calories: 52,
      protein: 0.3,
      fat: 0.2,
    }),
  };

  const foodMatcher = {
    pickCandidate: (_name, foods) =>
      foods.length
        ? { food: foods[0], confidence: 'high' }
        : null,
    rankCandidates: () => [],
  };

  const service = proxyquire(
    '../../services/nutritionSources/index',
    {
      './usdaClient': usdaClient,
      './nutrientMapper': nutrientMapper,
      './foodMatcher': foodMatcher,
      '../../utils/logger': loggerStub,
    }
  );

  return {
    lookupIngredient: service.lookupIngredient,
    getSearchCalls: () => searchCalls,
  };
}

describe('BE-02 USDA Malformed Response Regression Tests', () => {

  it('does not cache a malformed response and succeeds on retry', async () => {
    const mock = createLookup([
      // First response: malformed, no foods array.
      { unexpected: 'invalid response' },

      // Second response: valid USDA data.
      {
        foods: [
          {
            fdcId: 171688,
            description: 'Apples, raw',
            dataType: 'SR Legacy',
            foodNutrients: [],
          },
        ],
      },
    ]);

    const first = await mock.lookupIngredient('apples');

    expect(first.status).to.equal('unavailable');
    expect(first.reason).to.equal('invalid_response');

    // Retry the exact same query.
    const second = await mock.lookupIngredient('apples');

    expect(second.status).to.equal('found');
    expect(second.fdcId).to.equal(171688);
    expect(second.description).to.equal('Apples, raw');

    // Two searches prove that the first failure was not cached.
    expect(mock.getSearchCalls()).to.equal(2);
  });

  it('rejects a non-array USDA foods field', async () => {
    const mock = createLookup([
      { foods: 'not-an-array' },
    ]);

    const result = await mock.lookupIngredient('banana');

    expect(result.status).to.equal('unavailable');
    expect(result.reason).to.equal('invalid_response');
  });

  it('accepts a genuinely empty USDA foods array', async () => {
    const mock = createLookup([
      { foods: [] },
    ]);

    const first = await mock.lookupIngredient('unknownfood');
    const second = await mock.lookupIngredient('unknownfood');

    expect(first.status).to.equal('not_found');
    expect(second.status).to.equal('not_found');

    // A valid no-match result may be cached.
    expect(mock.getSearchCalls()).to.equal(1);
  });

});
