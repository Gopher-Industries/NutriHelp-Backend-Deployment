'use strict';

// Real Express routers and authentication middleware. No .env, live services or database.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const express = require('express');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const load = require('proxyquire').noCallThru();

const secret = randomBytes(32);
function token(role = 'user', overrides = {}) {
  return 'Bearer ' + jwt.sign({ userId: 21, role, type: 'access', ...overrides }, secret);
}
const logger = { warn() {}, error() {}, logError() {} };
const events = {
  getActiveBlock: () => null, registerAuthFailure: async () => {},
  getClientIp: () => '127.0.0.1', registerRbacViolation: async () => {},
};
const auth = load('../middleware/authenticateToken', {
  '../services/authService': { verifyAccessToken: value => jwt.verify(value, secret) },
  '../utils/logger': logger,
  '../Monitor_&_Logging/metrics': { recordAuthInvalidTokenAttempt() {} },
  '../services/securityEvents/securityResponseService': events,
});
const roles = load('../middleware/authorizeRoles', {
  '../services/supabaseClient': { supabaseService: { from: () => ({ insert: async () => ({}) }) } },
  '../utils/logger': logger,
  '../services/securityEvents/securityResponseService': events,
});
const access = load('../middleware/registeredAccess', {
  './authenticateToken': auth, './authorizeRoles': roles,
});

const calls = [];
const hit = (req, res) => { calls.push('handler'); res.sendStatus(200); };
const chat = load('../controller/chatbotController', {
  '../utils/logger': logger,
  '../services': {
    aiAndMedical: { chatbotService: {
      async getChatResponse({ userId }) { calls.push(userId); return { statusCode: 200, body: {} }; },
      async getChatHistory(id) { calls.push(id); return { statusCode: 200, body: {} }; },
      async clearChatHistory(id) { calls.push(id); return { statusCode: 200, body: {} }; },
      async addUrl() { calls.push('admin'); return { statusCode: 200, body: {} }; },
    } },
    authAndIdentity: { serviceError: { isServiceError: () => false } },
    shared: { apiResponse: { createErrorResponse: () => ({}) } },
  },
});
const account = load('../controller/accountController', {
  '../model/getMealPlanByUserIdAndDate.js': async id => { calls.push(id); return [{ id }]; },
});
const meal = load('../controller/mealPlanAIController', {
  '../services/mealPlanAIService': {
    async generateMealPlan() { calls.push('generated'); return { parsed: [], aiModelUsed: 'fixture' }; },
  },
  '../model/aiMealPlanModel': {
    async saveMealPlan({ userId }) { calls.push(userId); return 'fixture'; },
  },
});
const planModel = load('../model/aiMealPlanModel', {
  '../dbConnection.js': { from() {
    const fields = {};
    return {
      select() { return this; },
      eq(k, v) { fields[k] = v; return this; },
      async single() {
        calls.push(fields);
        return fields.user_id === 21 && fields.id === 'mine'
          ? { data: { id: 'mine' } } : { error: new Error('No matching plan') };
      },
    };
  } },
});
const feedback = load('../controller/mealPlanAIFeedbackController', {
  '../model/aiMealPlanModel': {
    getPlanById: planModel.getPlanById,
    async saveFeedback() { calls.push('saved'); return 'feedback'; },
  },
});
const api = express();
api.use(express.json());
function mount(path, file, stubs) {
  const prefix = file.startsWith('ai/') ? '../../' : '../';
  api.use(path, load('../routes/' + file, {
    [prefix + 'middleware/registeredAccess']: access, ...stubs,
  }));
}
mount('/api/account', 'account', { '../controller/accountController': account });
mount('/api/chatbot', 'chatbot', {
  '../controller': { aiAndMedical: { chatbot: chat } }, '../middleware/authorizeRoles': roles,
});
mount('/ai-model/chatbot', 'ai/chatbot', {
  'groq-sdk': class {}, chromadb: {}, uuid: {},
  multer: Object.assign(() => ({ single: () => hit }), { memoryStorage() {} }),
});
mount('/api/meal-plan', 'mealPlanAIRoutes', {
  '../controller/mealPlanAIController': meal,
  '../controller/mealPlanAIFeedbackController': feedback,
});
mount('/api/medical-report', 'medicalPrediction', {
  '../controller/medicalPredictionController': { predict: hit },
  '../controller/healthPlanController': { generateWeeklyPlan: hit },
});
mount('/ai-model/medical-report/plan', 'ai/healthPlan', { '../../services/aiHealthPlanService': {} });
mount('/api/health-tools', 'healthTools', {});
mount('/api/recipe', 'recipe', {
  '../controller/recipeController': { getUserRecipes: hit },
  '../middleware/validate': () => (_req, _res, next) => next(),
  '../validators/schemas': {},
});
mount('/api/health-news', 'healthNews', {
  '../controller/healthNewsController': {
    getCategories: hit, getTrendingNews: hit, getNewsById: hit, getAllNews: hit,
    createItem: hit, updateNews: hit, deleteNews: hit,
  },
});

const pass = (_req, _res, next) => next();
const appointments = load('../model/appointmentModel', {
  '../dbConnection.js': { from() {
    const filters = {};
    return {
      update() { return this; }, delete() { return this; }, select() { return this; },
      eq(k, v) { filters[k] = v; return this; },
      async maybeSingle() {
        calls.push(filters);
        return { data: filters.user_id === 21 && filters.id === '1' ? { id: '1' } : null };
      },
    };
  } },
});
const appointmentController = load('../controller/appointmentController', {
  '../model/appointmentModel': appointments, '../utils/logger': logger, '../dbConnection': {},
  'express-validator': { validationResult: () => ({ isEmpty: () => true }) },
});
mount('/api/appointments', 'appointment', {
  '../controller': { coreApp: { appointments: appointmentController } },
  '../validators/appointmentValidators.js': { createAppointment: pass },
  '../middleware/validateRequest.js': pass,
});
mount('/api/water-intake', 'waterIntake', {
  '../dbConnection': {}, '../utils/normalizeId': id => id,
});
mount('/api/shopping-list', 'shoppingList', {
  '../controller': { coreApp: { shoppingList: {
    getIngredientOptions: hit, generateFromMealPlan: hit, createShoppingList: hit,
    getShoppingList: hit, addShoppingListItem: hit, updateShoppingListItem: hit,
    deleteShoppingListItem: hit,
  } } },
  '../validators/shoppingListValidator.js': {
    getIngredientOptionsValidation: pass, generateFromMealPlanValidation: pass,
    createShoppingListValidation: pass, getShoppingListValidation: pass,
    addShoppingListItemValidation: pass, updateShoppingListItemValidation: pass,
    deleteShoppingListItemValidation: pass,
  },
  '../middleware/validateRequest.js': pass,
});
mount('/api/barcode', 'barcodeScanning', {
  '../controller/barcodeScanningController': { checkAllergen: hit },
  '../middleware/validate': () => pass, '../validators/utilitySchemas': {},
});
mount('/api/upload', 'upload', { '../controller/uploadController': { uploadFile: hit } });
const uploadStubs = {
  fs: { existsSync: () => true },
  multer: Object.assign(() => ({ single: () => hit }), { diskStorage() {}, memoryStorage() {} }),
};
mount('/api/imageClassification', 'imageClassification', {
  ...uploadStubs, '../controller/imageClassificationController.js': { predictImage: hit },
  '../validators/imageValidator.js': { validateImageUpload: pass },
  '../utils/apiResponse': {}, '../utils/messages': {},
});
mount('/api/recipeImageClassification', 'recipeImageClassification', {
  ...uploadStubs, '../controller/recipeImageClassificationController.js': { predictRecipeImage: hit },
  '../validators/recipeImageValidator.js': { validateRecipeImageUpload: pass },
});

const locked = [
  ['get', '/api/appointments'], ['post', '/api/appointments'],
  ['get', '/api/appointments/v2'], ['post', '/api/appointments/v2'],
  ['put', '/api/appointments/v2/1'], ['delete', '/api/appointments/v2/1'],
  ['post', '/api/barcode/scan'], ['get', '/api/water-intake'], ['post', '/api/water-intake'],
  ['get', '/api/shopping-list'], ['post', '/api/shopping-list'],
  ['post', '/api/shopping-list/from-meal-plan'], ['get', '/api/shopping-list/ingredient-options'],
  ['post', '/api/shopping-list/items'], ['patch', '/api/shopping-list/items/1'],
  ['delete', '/api/shopping-list/items/1'], ['post', '/api/upload'],
  ['post', '/api/imageClassification'], ['post', '/api/recipeImageClassification'],
  ['get', '/api/account'], ['get', '/api/recipe/user/21'],
  ['post', '/api/chatbot/query'], ['post', '/api/chatbot/history'], ['delete', '/api/chatbot/history'],
  ['post', '/api/chatbot/add_urls'], ['post', '/api/chatbot/add_pdfs'],
  ['post', '/ai-model/chatbot/chat'], ['post', '/ai-model/chatbot/chat_with_rag'],
  ['post', '/ai-model/chatbot/transcribe'], ['post', '/api/meal-plan/ai-generate'],
  ['post', '/api/meal-plan/feedback/mine'], ['post', '/api/medical-report/retrieve'],
  ['post', '/api/medical-report/plan'], ['post', '/ai-model/medical-report/plan/generate'],
  ['get', '/api/health-tools/bmi'], ['post', '/api/health-news'],
  ['put', '/api/health-news'], ['delete', '/api/health-news'],
];
for (const [method, path] of locked) {
  test(method.toUpperCase() + ' ' + path + ' rejects anonymous and guest requests', async () => {
    calls.length = 0;
    await request(api)[method](path).expect(401);
    await request(api)[method](path).set('Authorization', 'Bearer guest-demo').expect(401);
    await request(api)[method](path).set('Authorization', token('guest')).expect(403);
    assert.deepEqual(calls, []);
  });
}

test('expired, incomplete and refresh tokens cannot open the account', async () => {
  for (const fields of [{ exp: 1 }, { userId: null }, { type: 'refresh' }]) {
    await request(api).get('/api/account').set('Authorization', token('user', fields)).expect(401);
  }
});

test('the signed-in owner is used even when legacy user_id is omitted', async () => {
  calls.length = 0;
  const client = request(api);
  await client.get('/api/account').set('Authorization', token()).expect(200);
  await client.post('/api/chatbot/query').set('Authorization', token()).send({ user_input: 'test' }).expect(200);
  await client.post('/api/chatbot/history').set('Authorization', token()).send({ user_id: '21' }).expect(200);
  await client.delete('/api/chatbot/history').set('Authorization', token()).send({}).expect(200);
  assert.deepEqual(calls, [21, 21, 21, 21]);
});

test('reject cross-account requests before data access', async () => {
  calls.length = 0;
  const client = request(api);
  await client.get('/api/appointments/v2?userId=22').set('Authorization', token()).expect(403);
  await client.get('/api/water-intake?user_id=22').set('Authorization', token()).expect(403);
  await client.get('/api/shopping-list?user_id=21&userId=22').set('Authorization', token()).expect(403);
  await client.post('/api/barcode/scan').set('Authorization', token()).send({ user_id: 22 }).expect(403);
  await client.get('/api/account?user_id=22').set('Authorization', token()).expect(403);
  await client.get('/api/recipe/user/22').set('Authorization', token()).expect(403);
  await client.delete('/api/chatbot/history').set('Authorization', token()).send({ user_id: 22 }).expect(403);
  assert.deepEqual(calls, []);
});

test('appointment updates and deletes filter by both record ID and signed-in owner', async () => {
  for (const method of ['put', 'delete']) {
    calls.length = 0;
    await request(api)[method]('/api/appointments/v2/1').set('Authorization', token()).send({ user_id: 21 }).expect(200);
    await request(api)[method]('/api/appointments/v2/2').set('Authorization', token()).send({ user_id: 21 }).expect(404);
    assert.deepEqual(calls, [{ id: '1', user_id: 21 }, { id: '2', user_id: 21 }]);
  }
});

test('AI generation saves the verified user and feedback requires ownership', async () => {
  calls.length = 0;
  const client = request(api);
  await client.post('/api/meal-plan/ai-generate').set('Authorization', token()).send({}).expect(200);
  for (const [id, status] of [['other', 404], ['mine', 201]]) {
    await client.post('/api/meal-plan/feedback/' + id).set('Authorization', token()).send({ rating: 4 }).expect(status);
  }
  assert.deepEqual(calls, ['generated', 21, { id: 'other', user_id: 21 }, { id: 'mine', user_id: 21 }, 'saved']);
});

test('news reads remain public, news and knowledge-base writes require admin', async () => {
  await request(api).get('/api/health-news').expect(200);
  for (const path of ['/api/health-news', '/api/chatbot/add_urls', '/api/upload']) {
    await request(api).post(path).set('Authorization', token()).send({}).expect(403);
    await request(api).post(path).set('Authorization', token('admin')).send({}).expect(200);
  }
});
