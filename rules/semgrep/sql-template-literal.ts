function login (req: any, models: any) {
  // ruleid: lab.sql-query-template-literal
  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`, { plain: true })
  // ruleid: lab.sql-query-template-literal
  models.sequelize.query('SELECT * FROM Products WHERE name LIKE ' + req.query.q)
  // ok: lab.sql-query-template-literal
  models.sequelize.query('SELECT sql FROM sqlite_master')
  // ok: lab.sql-query-template-literal
  models.sequelize.query('SELECT * FROM Users WHERE email = :email', { replacements: { email: req.body.email } })
}
