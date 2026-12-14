
const assert = require('node:assert/strict');
const { foodSearchQuery } = require('../../validators/schemas');

describe('BE-02 Food Search Validation', () => {

  it('rejects a missing food query', () => {
    const result = foodSearchQuery.validate({});
    assert.ok(result.error);
  });

  it('rejects a one-character food query', () => {
    const result = foodSearchQuery.validate({ query: 'a' });
    assert.ok(result.error);
  });

  it('accepts a valid food query', () => {
    const result = foodSearchQuery.validate({ query: 'Apple' });
    assert.equal(result.error, undefined);
  });

});
