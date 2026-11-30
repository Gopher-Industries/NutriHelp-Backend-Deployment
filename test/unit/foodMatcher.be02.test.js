
const { expect } = require('chai');
const proxyquire = require('proxyquire').noCallThru();

const { rankCandidates, pickCandidate } = proxyquire(
  '../../services/nutritionSources/foodMatcher',
  {
    './nutrientMapper': {
      mapNutrients: () => ({ calories: 52 }),
      hasCoreNutrients: () => true,
    },
  }
);

const appleWithSkin = {
  fdcId: 101,
  description: 'Apples, raw, with skin',
  dataType: 'SR Legacy',
  foodNutrients: [],
};

const appleWithoutSkin = {
  fdcId: 102,
  description: 'Apples, raw, without skin',
  dataType: 'SR Legacy',
  foodNutrients: [],
};

describe('BE-02 Food Matching Regression Tests', () => {
  it('rejects apples without skin when searching for apples with skin', () => {
    const ranked = rankCandidates('apples with skin', [
      appleWithoutSkin,
      appleWithSkin,
    ]);

    expect(ranked).to.have.lengthOf(1);
    expect(ranked[0].food.fdcId).to.equal(101);
  });

  it('rejects apples with skin when searching for apples without skin', () => {
    const ranked = rankCandidates('apples without skin', [
      appleWithSkin,
      appleWithoutSkin,
    ]);

    expect(ranked).to.have.lengthOf(1);
    expect(ranked[0].food.fdcId).to.equal(102);
  });

  it('does not select a contradictory food when it is the only result', () => {
    const selected = pickCandidate('apples with skin', [
      appleWithoutSkin,
    ]);

    expect(selected).to.equal(null);
  });

  it('selects the correct apple when both alternatives are available', () => {
    const selected = pickCandidate('apples with skin', [
      appleWithoutSkin,
      appleWithSkin,
    ]);

    expect(selected).to.not.equal(null);
    expect(selected.food.fdcId).to.equal(101);
    expect(selected.confidence).to.equal('high');
  });
});
