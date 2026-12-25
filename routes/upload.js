const express = require('express');
const { adminAccess } = require('../middleware/registeredAccess');
const router = express.Router();
router.use(adminAccess);
const uploadController = require('../controller/uploadController');

router.post('/', uploadController.uploadFile);

module.exports = router;
