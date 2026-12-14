
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const proxyquire = require('proxyquire').noCallThru();

describe('BE-02 Nutrition API Route', () => {

  it('accepts a valid food search request', async () => {

    // Fake controller response
    const fakeController = {
      searchFood(req, res) {
        return res.status(200).json({
          success: true,
          data: [
            { id: 1, name: 'Apple' }
          ]
        });
      }
    };

    // Load the real route with our fake controller
    const foodRouter = proxyquire(
      '../../routes/fooddata',
      {
        '../controller/foodDatabaseController': fakeController
      }
    );

    // Create a small test application
    const app = express();
    app.use('/api/fooddata', foodRouter);

    // Send a simulated HTTP request
    const response = await request(app)
      .get('/api/fooddata/search')
      .query({ query: 'Apple' });

    assert.equal(response.status, 200);
    assert.equal(response.body.success, true);
    assert.equal(response.body.data[0].name, 'Apple');

  });

});

  // Test 2: Reject an invalid food search
  it('rejects a one-character food search', async () => {
    let controllerCalled = false;

    const fakeController = {
      searchFood(req, res) {
        controllerCalled = true;
        return res.status(200).json({
          success: true,
          data: []
        });
      }
    };

    const foodRouter = proxyquire(
      '../../routes/fooddata',
      {
        '../controller/foodDatabaseController': fakeController
      }
    );

    const app = express();
    app.use('/api/fooddata', foodRouter);

    const response = await request(app)
      .get('/api/fooddata/search')
      .query({ query: 'a' });

    assert.equal(response.status, 400);
    assert.equal(controllerCalled, false);
  });
