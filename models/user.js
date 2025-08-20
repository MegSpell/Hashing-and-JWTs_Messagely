/** User class for message.ly */

const db = require("../db");
const bcrypt = require("bcrypt");
const ExpressError = require("../expressError");
const { BCRYPT_WORK_FACTOR } = require("../config");

/** User of the site. */
class User {
  /** register new user
   *
   * Input: { username, password, first_name, last_name, phone }
   *
   * - Hash the password with bcrypt
   * - Set join_at and last_login_at to NOW()
   *
   * Returns:
   *   { username, password, first_name, last_name, phone }
   * (Yes, returns the *hashed* password — tests often inspect it)
   */
  static async register({ username, password, first_name, last_name, phone }) {
    // Hash the plain-text password
    const hashed = await bcrypt.hash(password, BCRYPT_WORK_FACTOR);

    // Insert user row and return selected fields
    const result = await db.query(
      `INSERT INTO users
         (username, password, first_name, last_name, phone, join_at, last_login_at)
       VALUES ($1, $2, $3, $4, $5, current_timestamp, current_timestamp)
       RETURNING username, password, first_name, last_name, phone`,
      [username, hashed, first_name, last_name, phone]
    );

    return result.rows[0];
  }

  /** Authenticate
   *
   * Given a username and plain-text password, return true/false.
   * - Fetch the hashed password
   * - Compare using bcrypt.compare
   */
  static async authenticate(username, password) {
    const res = await db.query(
      `SELECT password FROM users WHERE username = $1`,
      [username]
    );
    const user = res.rows[0];
    if (!user) return false;

    return await bcrypt.compare(password, user.password);
  }

  /** Update last_login_at for user (no return)
   *
   * - Sets last_login_at = NOW()
   * - Throws 404 if user doesn’t exist
   */
  static async updateLoginTimestamp(username) {
    const res = await db.query(
      `UPDATE users
         SET last_login_at = current_timestamp
       WHERE username = $1
       RETURNING username`,
      [username]
    );

    if (!res.rows[0]) {
      throw new ExpressError(`No such user: ${username}`, 404);
    }
  }

  /** All users (basic info)
   *
   * Returns:
   *   [{ username, first_name, last_name, phone }, ...]
   */
  static async all() {
    const res = await db.query(
      `SELECT username, first_name, last_name, phone
         FROM users
         ORDER BY username`
    );
    return res.rows;
  }

  /** Get a single user by username
   *
   * Returns:
   *   { username, first_name, last_name, phone, join_at, last_login_at }
   *
   * Throws 404 if user not found.
   */
  static async get(username) {
    const res = await db.query(
      `SELECT username, first_name, last_name, phone, join_at, last_login_at
         FROM users
        WHERE username = $1`,
      [username]
    );
    const user = res.rows[0];
    if (!user) throw new ExpressError(`No such user: ${username}`, 404);
    return user;
  }

  /** Messages FROM this user
   *
   * Returns:
   *   [{
   *     id,
   *     to_user: { username, first_name, last_name, phone },
   *     body,
   *     sent_at,
   *     read_at
   *   }, ...]
   */
  static async messagesFrom(username) {
    const res = await db.query(
      `SELECT m.id,
              m.to_username,
              u.first_name AS to_first_name,
              u.last_name  AS to_last_name,
              u.phone      AS to_phone,
              m.body,
              m.sent_at,
              m.read_at
         FROM messages AS m
         JOIN users    AS u ON m.to_username = u.username
        WHERE m.from_username = $1
        ORDER BY m.id`,
      [username]
    );

    // Reshape rows into the nested object the tests expect
    return res.rows.map(m => ({
      id: m.id,
      to_user: {
        username: m.to_username,
        first_name: m.to_first_name,
        last_name: m.to_last_name,
        phone: m.to_phone
      },
      body: m.body,
      sent_at: m.sent_at,
      read_at: m.read_at
    }));
  }

  /** Messages TO this user
   *
   * Returns:
   *   [{
   *     id,
   *     from_user: { username, first_name, last_name, phone },
   *     body,
   *     sent_at,
   *     read_at
   *   }, ...]
   */
  static async messagesTo(username) {
    const res = await db.query(
      `SELECT m.id,
              m.from_username,
              u.first_name AS from_first_name,
              u.last_name  AS from_last_name,
              u.phone      AS from_phone,
              m.body,
              m.sent_at,
              m.read_at
         FROM messages AS m
         JOIN users    AS u ON m.from_username = u.username
        WHERE m.to_username = $1
        ORDER BY m.id`,
      [username]
    );

    return res.rows.map(m => ({
      id: m.id,
      from_user: {
        username: m.from_username,
        first_name: m.from_first_name,
        last_name: m.from_last_name,
        phone: m.from_phone
      },
      body: m.body,
      sent_at: m.sent_at,
      read_at: m.read_at
    }));
  }
}

module.exports = User;
