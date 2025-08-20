/** POST /login - login: {username, password} => {token}
 *
 * Make sure to update their last-login!
 *
 **/


/** POST /register - register user: registers, logs in, and returns token.
 *
 * {username, password, first_name, last_name, phone} => {token}.
 *
 *  Make sure to update their last-login!
 */


const express = require("express");
const router = new express.Router();
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const db = require("../db");
const User = require("../models/user");
const ExpressError = require("../expressError");
const { SECRET_KEY, BCRYPT_WORK_FACTOR } = require("../config");

/** POST /auth/register => { token }
 * body: { username, password, first_name, last_name, phone }
 * - Hashes password
 * - Sets join_at & last_login_at on insert
 * - Returns JWT for immediate use
 * 
 * ********
 * routes/auth.js already uses absolute paths so removed /auth before the register because test was failing
 * 
 */
router.post("/register", async function (req, res, next) {
  try {
    const { username, password, first_name, last_name, phone } = req.body;

    // Create user row (join_at & last_login_at set to NOW())
    await db.query(
      `INSERT INTO users
         (username, password, first_name, last_name, phone, join_at, last_login_at)
       VALUES ($1, $2, $3, $4, $5, current_timestamp, current_timestamp)`,
      [username, await bcrypt.hash(password, BCRYPT_WORK_FACTOR), first_name, last_name, phone]
    );

    const token = jwt.sign({ username }, SECRET_KEY);
    return res.json({ token });
  } catch (err) {
    return next(err);
  }
});

/** POST /auth/login => { token }
 * body: { username, password }
 * - Verifies password
 * - Updates last_login_at
 * - Returns JWT
 */
router.post("/login", async function (req, res, next) {
  try {
    const { username, password } = req.body;

    const result = await db.query(
      `SELECT username, password FROM users WHERE username = $1`,
      [username]
    );
    const user = result.rows[0];
    if (!user) throw new ExpressError("Invalid user/password", 400);

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) throw new ExpressError("Invalid user/password", 400);

    await User.updateLoginTimestamp(username);

    const token = jwt.sign({ username }, SECRET_KEY);
    return res.json({ token });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
