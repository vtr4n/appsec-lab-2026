import vm from 'vm'
import { eval as safeEval } from 'notevil'

export function b2bOrder (req: any, res: any) {
  const orderLinesData = req.body.orderLinesData || ''
  const sandbox = vm.createContext({ safeEval, orderLinesData })
  // ruleid: lab.request-data-to-code-execution
  vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
  res.json({ ok: true })
}

export function calc (req: any, res: any) {
  // ruleid: lab.request-data-to-code-execution
  res.send(String(eval(req.query.expr)))
}

export function captcha (res: any) {
  const expression = `${Math.floor(Math.random() * 10)}+${Math.floor(Math.random() * 10)}`
  // ok: lab.request-data-to-code-execution
  res.send(String(eval(expression)))
}
