const express = require('express');
const { registeredAccess, requireOwnUser } = require('../middleware/registeredAccess');
const router = express.Router();
router.use(registeredAccess, requireOwnUser);
const controller = require("../controller/accountController");

router.route('/').get(controller.getAllAccount);

module.exports = router;