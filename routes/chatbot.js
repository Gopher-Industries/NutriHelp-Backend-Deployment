const express = require('express');
const { registeredAccess, requireOwnUser } = require('../middleware/registeredAccess');
const authorizeRoles = require('../middleware/authorizeRoles');
const router = express.Router();
router.use(registeredAccess, requireOwnUser);
const { aiAndMedical } = require('../controller');

const { chatbot: chatbotController } = aiAndMedical;

router.route('/query').post(chatbotController.getChatResponse);

// router.route('/chat').post(chatbotController.getChatResponse);
router.route('/add_urls').post(authorizeRoles('admin'), chatbotController.addURL);
router.route('/add_pdfs').post(authorizeRoles('admin'), chatbotController.addPDF);

router.route('/history').post(chatbotController.getChatHistory);
router.route('/history').delete(chatbotController.clearChatHistory);

module.exports = router;
