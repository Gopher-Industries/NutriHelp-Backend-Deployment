const express = require('express');
const { registeredAccess, requireOwnUser } = require('../middleware/registeredAccess');
const router = express.Router();
router.use(registeredAccess, requireOwnUser);
const controller = require('../controller/barcodeScanningController');
const validate = require('../middleware/validate');
const { barcodeScan } = require('../validators/utilitySchemas');

// Standardized Barcode Scan Endpoint
router.post('/scan', validate(barcodeScan, 'body'), controller.checkAllergen);

module.exports = router;
