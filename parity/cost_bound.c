/* The node's own Simplicity library on one program: its commitment root and
 * the cost bound simplicity_analyseBounds gives, in milli weight units.
 *
 *   cost_bound < input
 *
 * reads the program's hex, then optionally `w` and the witness data's hex
 * (`w` alone for none), from standard input, separated by white space (a
 * 256 KiB program's hex is longer than one argument may be), and prints "cmr <hex> cost_milli <n>", or "error <code>". Without witness data
 * the program is typed and bounded as it is committed, every branch kept,
 * which is what a descriptor's max_cost_wu is; with witness data it is decoded
 * as a spend's pruned program is. Built against a node checkout's
 * src/simplicity by parity/check_costs.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bitstream.h"
#include "dag.h"
#include "deserialize.h"
#include "eval.h"
#include "typeInference.h"
#include "elements/primitive.h"
#include "simplicity_alloc.h"

/* The next token of standard input, or NULL at its end. */
static char *token(void) {
  size_t cap = 1024, n = 0;
  char *s = malloc(cap);
  int c;
  while ((c = getchar()) != EOF && (c == ' ' || c == '\n' || c == '\t' || c == '\r'));
  if (c == EOF) { free(s); return NULL; }
  do {
    if (n + 1 >= cap) s = realloc(s, cap *= 2);
    s[n++] = (char)c;
  } while ((c = getchar()) != EOF && c != ' ' && c != '\n' && c != '\t' && c != '\r');
  s[n] = 0;
  return s;
}

static unsigned char *unhex(const char *s, size_t *len) {
  size_t n = strlen(s) / 2;
  unsigned char *b = malloc(n ? n : 1);
  for (size_t i = 0; i < n; ++i) sscanf(s + 2 * i, "%2hhx", &b[i]);
  *len = n;
  return b;
}

int main(void) {
  char *ph = token(), *wh = token();
  if (!ph || (wh && wh[0] != 'w')) { fprintf(stderr, "usage: cost_bound < <program hex> [w<witness hex>]\n"); return 2; }
  size_t plen, wlen = 0;
  unsigned char *prog = unhex(ph, &plen);
  unsigned char *wit = wh ? unhex(wh + 1, &wlen) : NULL;
  bitstream stream = initializeBitstream(prog, plen);
  combinator_counters census;
  dag_node *dag = NULL;
  int_fast32_t len = simplicity_decodeMallocDag(&dag, simplicity_elements_decodeJet, &census, &stream);
  if (len <= 0) { printf("error %d\n", (int)len); return 1; }
  simplicity_err err = simplicity_closeBitstream(&stream);
  if (!IS_OK(err)) { printf("error %d\n", (int)err); return 1; }
  type *type_dag = NULL;
  err = simplicity_mallocTypeInference(&type_dag, simplicity_elements_mallocBoundVars, dag, (uint_fast32_t)len, &census);
  if (!IS_OK(err)) { printf("error %d\n", (int)err); return 1; }
  if (0 != dag[len-1].sourceType || 0 != dag[len-1].targetType) { printf("error not-a-program\n"); return 1; }
  if (wit) {
    bitstream ws = initializeBitstream(wit, wlen);
    err = simplicity_fillWitnessData(dag, type_dag, (uint_fast32_t)len, &ws);
    if (IS_OK(err)) err = simplicity_closeBitstream(&ws);
    if (!IS_OK(err)) { printf("error %d\n", (int)err); return 1; }
  }
  ubounded cells, uwords, frames, cost;
  err = simplicity_analyseBounds(&cells, &uwords, &frames, &cost, UBOUNDED_MAX, 0, UBOUNDED_MAX, dag, type_dag, (size_t)len);
  if (!IS_OK(err)) { printf("error %d\n", (int)err); return 1; }
  printf("cmr ");
  unsigned char cmr[32];
  sha256_fromMidstate(cmr, dag[len-1].cmr.s);
  for (int i = 0; i < 32; ++i) printf("%02x", cmr[i]);
  printf(" cost_milli %lu\n", (unsigned long)cost);
  simplicity_free(type_dag);
  simplicity_free(dag);
  free(prog); free(wit);
  return 0;
}
