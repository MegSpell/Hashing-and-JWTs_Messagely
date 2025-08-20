/** GET /:id - get detail of message.
 *
 * => {message: {id,
 *               body,
 *               sent_at,
 *               read_at,
 *               from_user: {username, first_name, last_name, phone},
 *               to_user: {username, first_name, last_name, phone}}
 *
 * Make sure that the currently-logged-in users is either the to or from user.
 *
 **/


/** POST / - post message.
 *
 * {to_username, body} =>
 *   {message: {id, from_username, to_username, body, sent_at}}
 *
 **/


/** POST/:id/read - mark message as read:
 *
 *  => {message: {id, read_at}}
 *
 * Make sure that the only the intended recipient can mark as read.
 *
 **/


const express = require("express");
const router = new express.Router();
const Message = require("../models/message");
const ExpressError = require("../expressError");
const { ensureLoggedIn } = require("../middleware/auth");

/** GET /messages/:id => { message: {id, body, sent_at, read_at, from_user:{...}, to_user:{...}} }
 * Permitted iff req.user.username is the from or to user.
 */
router.get("/messages/:id", ensureLoggedIn, async function (req, res, next) {
  try {
    const msg = await Message.get(req.params.id);
    const u = req.user && req.user.username;

    const isSender = msg.from_user.username === u;
    const isRecipient = msg.to_user.username === u;
    if (!isSender && !isRecipient) throw new ExpressError("Unauthorized", 401);

    return res.json({ message: msg });
  } catch (err) {
    return next(err);
  }
});

/** POST /messages => { message: {id, from_username, to_username, body, sent_at} } */
router.post("/messages", ensureLoggedIn, async function (req, res, next) {
  try {
    const from_username = req.user.username;          // sender = current user
    const { to_username, body } = req.body;

    const message = await Message.create({ from_username, to_username, body });
    return res.json({ message });
  } catch (err) {
    return next(err);
  }
});

/** POST /messages/:id/read => { message: { id, read_at } }
 * Permitted iff current user is the recipient.
 */
router.post("/messages/:id/read", ensureLoggedIn, async function (req, res, next) {
  try {
    const msg = await Message.get(req.params.id);
    const u = req.user.username;

    if (msg.to_user.username !== u) throw new ExpressError("Unauthorized", 401);

    const updated = await Message.markRead(req.params.id);
    return res.json({ message: updated });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;

