/**
 * @name NPR1 variant analysis: unchecked copy / index / lifetime / size
 * @description CI/config-only CodeQL queries mirroring
 *              static-analysis/variant_rules.py. CodeQL is not installed
 *              on the dev machine; these run only via the CodeQL
 *              GitHub workflow (.github/workflows/codeql.yml) and have
 *              not been executed locally.
 * @kind problem
 * @problem.severity error
 * @id npr/variant-analysis
 */
import cpp

// Variant 1: memcpy whose length expression differs from the malloc
// size expression in the same function (capacity check missing).
from Function f, FunctionCall alloc, FunctionCall copy
where
  alloc.getTarget().getName() = "malloc" and
  copy.getTarget().getName() = "memcpy" and
  alloc.getEnclosingFunction() = f and
  copy.getEnclosingFunction() = f and
  alloc.getArgument(0).toString() != copy.getArgument(2).toString()
select copy, "memcpy length may exceed allocation capacity in " + f.getName()
