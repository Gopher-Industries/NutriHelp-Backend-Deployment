const express = require('express');
const { registeredAccess } = require('../middleware/registeredAccess');
const router = express.Router();
router.use(registeredAccess);
const controller = require("../controller/healthToolsController");

router.get("/bmi",controller.getBmi)

module.exports = router; 