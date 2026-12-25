const express = require('express');
const { registeredAccess } = require('../middleware/registeredAccess');
const router = express.Router();
router.use(registeredAccess);
const medicalPredictionController = require('../controller/medicalPredictionController');
const healthPlanController = require('../controller/healthPlanController');

// router.route('/predict').post(obesityPredictionController.predict);
router.route('/retrieve').post(medicalPredictionController.predict);

router.route('/plan').post(healthPlanController.generateWeeklyPlan);

module.exports = router;
