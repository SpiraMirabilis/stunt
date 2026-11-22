%{
/******************************************************************************
  Copyright (c) 1992, 1995, 1996 Xerox Corporation.  All rights reserved.
  Portions of this code were written by Stephen White, aka ghond.
  Use and copying of this software and preparation of derivative works based
  upon this software are permitted.  Any distribution of this software or
  derivative works must comply with all applicable United States export
  control laws.  This software is made available AS IS, and Xerox Corporation
  makes no warranty about the software, its performance or its conformity to
  any specification.  Any person obtaining a copy of this software is requested
  to send their name and post office or electronic mail address to:
    Pavel Curtis
    Xerox PARC
    3333 Coyote Hill Rd.
    Palo Alto, CA 94304
    Pavel@Xerox.Com
 *****************************************************************************/

/*************************************************************************/
/* NOTE: If you add an #include here, make sure you properly update the  */
/*       parser.o dependency line in the Makefile.                       */
/*************************************************************************/

#include "my-ctype.h"
#include "my-math.h"
#include "my-stdlib.h"
#include "my-string.h"

#include "ast.h"
#include "code_gen.h"
#include "color.h"
#include "config.h"
#include "decompile.h"
#include "functions.h"
#include "keywords.h"
#include "list.h"
#include "log.h"
#include "numbers.h"
#include "opcode.h"
#include "parser.h"
#include "program.h"
#include "storage.h"
#include "streams.h"
#include "structures.h"
#include "sym_table.h"
#include "utils.h"
#include "version.h"

static Stmt            *prog_start;
static int              dollars_ok;
static DB_Version       language_version;

static void     error(const char *, const char *);
static void     warning(const char *, const char *);
static int      find_id(char *name);
static void     yyerror(const char *s);
static int      yylex(void);
static Scatter *scatter_from_arglist(Arg_List *);
static Scatter *add_scatter_item(Scatter *, Scatter *);
static void     vet_scatter(Scatter *);
static void     push_loop_name(const char *);
static void     pop_loop_name(void);
static void     suspend_loop_scope(void);
static void     resume_loop_scope(void);

enum loop_exit_kind { LOOP_BREAK, LOOP_CONTINUE };

static void     check_loop_name(const char *, enum loop_exit_kind);
%}

/* The line of every token, for the `lineno' fields of the tree. */
%locations

%union {
  Stmt         *stmt;
  Expr         *expr;
  int           integer;
  Objid         object;
  double       *real;
  char         *string;
  enum error    error;
  Arg_List     *args;
  Map_List     *map;
  Cond_Arm     *arm;
  Except_Arm   *except;
  Scatter      *scatter;
}

%type   <stmt>   statements statement elsepart
%type   <arm>    elseifs
%type   <expr>   expr default
%type   <args>   arglist ne_arglist codes
%type   <map>    maplist
%type   <except> except excepts
%type   <string> opt_id
%type   <scatter> scatter scatter_item

%token  <integer> tINTEGER
%token  <object> tOBJECT
%token  <real> tFLOAT
%token  <string> tSTRING tID tBYTES
%token  <error> tERROR
%token  <integer> tCOLOR
%token  tIF tELSE tELSEIF tENDIF tFOR tIN tENDFOR tRETURN tFORK tENDFORK
%token  tWHILE tENDWHILE tTRY tENDTRY tEXCEPT tFINALLY tANY tBREAK tCONTINUE

%token  tTO tARROW tMAP

%right  '='
%nonassoc '?' '|'
%left   tOR tAND
%left   tEQ tNE '<' tLE '>' tGE tIN
%left   tBITOR tBITAND tBITXOR
%left   tBITSHL tBITSHR
%left   '+' '-'
%left   '*' '/' '%'
%right  '^'
%left   '!' '~' tUNARYMINUS
%nonassoc '.' ':' '[' '$'

%%

program:  statements
		{ prog_start = $1; }
	;

statements:
	  /* NOTHING */
		{ $$ = 0; }
	| statements statement
		{
		    if ($1) {
			Stmt *tmp = $1;
			
			while (tmp->next)
			    tmp = tmp->next;
			tmp->next = $2;
			$$ = $1;
		    } else
			$$ = $2;
		}
	;

statement:
	  tIF '(' expr ')' statements elseifs elsepart tENDIF
		{

		    $$ = alloc_stmt(STMT_COND);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @8.first_line;
		    $$->s.cond.else_lineno = $7 ? @7.first_line : 0;
		    $$->s.cond.arms = alloc_cond_arm($3, $5);
		    $$->s.cond.arms->lineno = @1.first_line;
		    $$->s.cond.arms->next = $6;
		    $$->s.cond.otherwise = $7;
		}
	| tFOR tID tIN '(' expr ')'
		{
		    push_loop_name($2);
		}
	  statements tENDFOR
		{
		    $$ = alloc_stmt(STMT_LIST);
		    $$->s.list.id = find_id($2);
		    $$->s.list.index = -1;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @9.first_line;
		    $$->s.list.expr = $5;
		    $$->s.list.body = $8;
		    pop_loop_name();
		}
	| tFOR tID ',' tID tIN '(' expr ')'
		{
		    push_loop_name($2);
		    push_loop_name($4);
		}
	  statements tENDFOR
		{
		    $$ = alloc_stmt(STMT_LIST);
		    $$->s.list.id = find_id($2);
		    $$->s.list.index = find_id($4);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @11.first_line;
		    $$->s.list.expr = $7;
		    $$->s.list.body = $10;
		    pop_loop_name();
		    pop_loop_name();
		}
	| tFOR tID tIN '[' expr tTO expr ']'
		{
		    push_loop_name($2);
		}
	  statements tENDFOR
		{
		    $$ = alloc_stmt(STMT_RANGE);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @11.first_line;
		    $$->s.range.id = find_id($2);
		    $$->s.range.from = $5;
		    $$->s.range.to = $7;
		    $$->s.range.body = $10;
		    pop_loop_name();
		}
	| tWHILE '(' expr ')'
		{
		    push_loop_name(0);
		}
	  statements tENDWHILE
		{
		    $$ = alloc_stmt(STMT_WHILE);
		    $$->s.loop.id = -1;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @7.first_line;
		    $$->s.loop.condition = $3;
		    $$->s.loop.body = $6;
		    pop_loop_name();
		}
	| tWHILE tID '(' expr ')'
		{
		    push_loop_name($2);
		}
	  statements tENDWHILE
		{
		    $$ = alloc_stmt(STMT_WHILE);
		    $$->s.loop.id = find_id($2);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @8.first_line;
		    $$->s.loop.condition = $4;
		    $$->s.loop.body = $7;
		    pop_loop_name();
		}
	| tFORK '(' expr ')'
		{
		    suspend_loop_scope();
		}
	  statements tENDFORK
		{
		    $$ = alloc_stmt(STMT_FORK);
		    $$->s.fork.id = -1;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @7.first_line;
		    $$->s.fork.time = $3;
		    $$->s.fork.body = $6;
		    resume_loop_scope();
		}
	| tFORK tID '(' expr ')'
		{
		    suspend_loop_scope();
		}
	  statements tENDFORK
		{
		    $$ = alloc_stmt(STMT_FORK);
		    $$->s.fork.id = find_id($2);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @8.first_line;
		    $$->s.fork.time = $4;
		    $$->s.fork.body = $7;
		    resume_loop_scope();
		}
	| expr ';'
		{
		    $$ = alloc_stmt(STMT_EXPR);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @2.first_line;
		    $$->s.expr = $1;
		}
	| tBREAK ';'
		{
		    check_loop_name(0, LOOP_BREAK);
		    $$ = alloc_stmt(STMT_BREAK);
		    $$->s.exit = -1;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @2.first_line;
		}
	| tBREAK tID ';'
		{
		    check_loop_name($2, LOOP_BREAK);
		    $$ = alloc_stmt(STMT_BREAK);
		    $$->s.exit = find_id($2);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @3.first_line;
		}
	| tCONTINUE ';'
		{
		    check_loop_name(0, LOOP_CONTINUE);
		    $$ = alloc_stmt(STMT_CONTINUE);
		    $$->s.exit = -1;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @2.first_line;
		}
	| tCONTINUE tID ';'
		{
		    check_loop_name($2, LOOP_CONTINUE);
		    $$ = alloc_stmt(STMT_CONTINUE);
		    $$->s.exit = find_id($2);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @3.first_line;
		}
	| tRETURN expr ';'
		{
		    $$ = alloc_stmt(STMT_RETURN);
		    $$->s.expr = $2;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @3.first_line;
		}
	| tRETURN ';'
		{
		    $$ = alloc_stmt(STMT_RETURN);
		    $$->s.expr = 0;
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @2.first_line;
		}
	| ';'
		{ $$ = 0; }
	| tTRY statements excepts tENDTRY
		{
		    $$ = alloc_stmt(STMT_TRY_EXCEPT);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @4.first_line;
		    $$->s._catch.body = $2;
		    $$->s._catch.excepts = $3;
		}
	| tTRY statements tFINALLY statements tENDTRY
		{
		    $$ = alloc_stmt(STMT_TRY_FINALLY);
		    $$->lineno = @1.first_line;
		    $$->end_lineno = @5.first_line;
		    $$->s.finally.handler_lineno = @3.first_line;
		    $$->s.finally.body = $2;
		    $$->s.finally.handler = $4;
		}
	;

elseifs:
	  /* NOTHING */
		{ $$ = 0; }
	| elseifs tELSEIF '(' expr ')' statements
		{
		    Cond_Arm *this_arm = alloc_cond_arm($4, $6);

		    this_arm->lineno = @2.first_line;
		    
		    if ($1) {
		        Cond_Arm *tmp = $1;

			while (tmp->next)
			    tmp = tmp->next;
			tmp->next = this_arm;
			$$ = $1;
		    } else
			$$ = this_arm;
		}
	;

elsepart:
	  /* NOTHING */
		{ $$ = 0; }
	| tELSE statements
		{ $$ = $2; }
	;

excepts:
	  tEXCEPT except
		{
		    $2->lineno = @1.first_line;
		    $$ = $2;
		}
	| excepts tEXCEPT
		{
		    Except_Arm *tmp = $1;
		    int        count = 1;
		    
		    while (tmp->next) {
			tmp = tmp->next;
			count++;
		    }
		    if (!tmp->codes)
			yyerror("Unreachable EXCEPT clause");
		    else if (count > 255)
			yyerror("Too many EXCEPT clauses (max. 255)");
		}
	  except
		{
		    Except_Arm *tmp = $1;
		    
		    while (tmp->next)
			tmp = tmp->next;

		    $4->lineno = @2.first_line;
		    tmp->next = $4;
		    $$ = $1;
		}
	;

except:
	  opt_id '(' codes ')' statements
		{ $$ = alloc_except($1 ? find_id($1) : -1, $3, $5); }
	;

opt_id:
	  /* NOTHING */
		{ $$ = 0; }
	| tID
		{ $$ = $1; }
	;

expr:
	  tINTEGER
		{
		    $$ = alloc_var(TYPE_INT);
		    $$->e.var.v.num = $1;
		}
	| tFLOAT
		{
		    $$ = alloc_var(TYPE_FLOAT);
		    $$->e.var.v.fnum = $1;
		}
	| tSTRING
		{
		    $$ = alloc_var(TYPE_STR);
		    $$->e.var.v.str = str_sealed($1);
		}
	| tBYTES
		{
		    $$ = alloc_var(TYPE_BYTES);
		    $$->e.var.v.str = str_sealed($1);
		}
	| tOBJECT
		{
		    $$ = alloc_var(TYPE_OBJ);
		    $$->e.var.v.obj = $1;
		}
	| tCOLOR
		{
		    $$ = alloc_var(TYPE_COLOR);
		    $$->e.var.v.color = $1;
		}
	| tERROR
		{
		    $$ = alloc_var(TYPE_ERR);
		    $$->e.var.v.err = $1;
		}
	| tID
		{
		    $$ = alloc_expr(EXPR_ID);
		    $$->e.id = find_id($1);
		}
	| '$' tID
		{
		    /* Treat $foo like #0.("foo") */
		    Expr *obj = alloc_var(TYPE_OBJ);
		    Expr *prop = alloc_var(TYPE_STR);
		    obj->e.var.v.obj = 0;
		    prop->e.var.v.str = str_sealed($2);
		    $$ = alloc_binary(EXPR_PROP, obj, prop);
		}
	| expr '.' tID
		{
		    /* Treat foo.bar like foo.("bar") for simplicity */
		    Expr *prop = alloc_var(TYPE_STR);
		    prop->e.var.v.str = str_sealed($3);
		    $$ = alloc_binary(EXPR_PROP, $1, prop);
		}
	| expr '.' '(' expr ')'
		{
		    $$ = alloc_binary(EXPR_PROP, $1, $4);
		}
	| expr ':' tID '(' arglist ')'
		{
		    /* treat foo:bar(args) like foo:("bar")(args) */
		    Expr *verb = alloc_var(TYPE_STR);
		    verb->e.var.v.str = str_sealed($3);
		    $$ = alloc_verb($1, verb, $5);
		}
	| '$' tID '(' arglist ')'
		{
		    /* treat $bar(args) like #0:("bar")(args) */
		    Expr *obj = alloc_var(TYPE_OBJ);
		    Expr *verb = alloc_var(TYPE_STR);
		    obj->e.var.v.obj = 0;
		    verb->e.var.v.str = str_sealed($2);
		    $$ = alloc_verb(obj, verb, $4);
		}
	| expr ':' '(' expr ')' '(' arglist ')'
		{
		    $$ = alloc_verb($1, $4, $7);
		}
	| expr '[' dollars_up expr ']'
		{
		    dollars_ok--;
		    $$ = alloc_binary(EXPR_INDEX, $1, $4);
		}
	| expr '[' dollars_up expr tTO expr ']'
		{
		    dollars_ok--;
		    $$ = alloc_expr(EXPR_RANGE);
		    $$->e.range.base = $1;
		    $$->e.range.from = $4;
		    $$->e.range.to = $6;
		}
	| '^'
		{
		    if (!dollars_ok)
			yyerror("Illegal context for `^' expression.");
		    $$ = alloc_expr(EXPR_FIRST);
		}
	| '$'
		{
		    if (!dollars_ok)
			yyerror("Illegal context for `$' expression.");
		    $$ = alloc_expr(EXPR_LAST);
		}
	| expr '=' expr
                {
		    Expr *e = $1;

		    if (e->kind == EXPR_LIST) {
			e->kind = EXPR_SCATTER;
			if (e->e.list) {
			    e->e.scatter = scatter_from_arglist(e->e.list);
			    vet_scatter(e->e.scatter);
			} else
			    yyerror("Empty list in scattering assignment.");
		    } else {
			if (e->kind == EXPR_RANGE)
			    e = e->e.range.base;
			while (e->kind == EXPR_INDEX)
			    e = e->e.bin.lhs;
			if (e->kind != EXPR_ID  &&  e->kind != EXPR_PROP)
			    yyerror("Illegal expression on left side of"
				    " assignment.");
		    }
		    $$ = alloc_binary(EXPR_ASGN, $1, $3);
	        }
	| '{' scatter '}' '=' expr
		{
		    Expr       *e = alloc_expr(EXPR_SCATTER);

		    e->e.scatter = $2;
		    vet_scatter($2);
		    $$ = alloc_binary(EXPR_ASGN, e, $5);
		}
	| tID '(' arglist ')'
		{
		    unsigned f_no;

		    $$ = alloc_expr(EXPR_CALL);
		    if ((f_no = number_func_by_name($1)) == FUNC_NOT_FOUND) {
			/* Replace with call_function("$1", @args) */
			Expr           *fname = alloc_var(TYPE_STR);
			Arg_List       *a = alloc_arg_list(ARG_NORMAL, fname);

			fname->e.var.v.str = str_sealed($1);
			a->next = $3;
			warning("Unknown built-in function: ", $1);
			$$->e.call.func = number_func_by_name("call_function");
			$$->e.call.args = a;
		    } else {
			$$->e.call.func = f_no;
			$$->e.call.args = $3;
			dealloc_string($1);
		    }
		}
	| expr '+' expr
		{
		    $$ = alloc_binary(EXPR_PLUS, $1, $3);
		}
	| expr '-' expr
		{
		    $$ = alloc_binary(EXPR_MINUS, $1, $3);
		}
	| expr '*' expr
		{
		    $$ = alloc_binary(EXPR_TIMES, $1, $3);
		}
	| expr '/' expr
		{
		    $$ = alloc_binary(EXPR_DIVIDE, $1, $3);
		}
	| expr '%' expr
		{
		    $$ = alloc_binary(EXPR_MOD, $1, $3);
		}
	| expr '^' expr
		{
		    $$ = alloc_binary(EXPR_EXP, $1, $3);
		}
	| expr tAND expr
		{
		    $$ = alloc_binary(EXPR_AND, $1, $3);
		}
	| expr tOR expr
		{
		    $$ = alloc_binary(EXPR_OR, $1, $3);
		}
	| expr tBITOR expr
		{
		    $$ = alloc_binary(EXPR_BITOR, $1, $3);
		}
	| expr tBITAND expr
		{
		    $$ = alloc_binary(EXPR_BITAND, $1, $3);
		}
	| expr tBITXOR expr
		{
		    $$ = alloc_binary(EXPR_BITXOR, $1, $3);
		}
	| expr tEQ expr
		{
		    $$ = alloc_binary(EXPR_EQ, $1, $3);
		}
	| expr tNE expr
		{
		    $$ = alloc_binary(EXPR_NE, $1, $3);
		}
	| expr '<' expr
		{
		    $$ = alloc_binary(EXPR_LT, $1, $3);
		}
	| expr tLE expr
		{
		    $$ = alloc_binary(EXPR_LE, $1, $3);
		}
	| expr '>' expr
		{
		    $$ = alloc_binary(EXPR_GT, $1, $3);
		}
	| expr tGE expr
		{
		    $$ = alloc_binary(EXPR_GE, $1, $3);
		}
	| expr tIN expr
		{
		    $$ = alloc_binary(EXPR_IN, $1, $3);
		}
	| expr tBITSHL expr
		{
		    $$ = alloc_binary(EXPR_BITSHL, $1, $3);
		}
	| expr tBITSHR expr
		{
		    $$ = alloc_binary(EXPR_BITSHR, $1, $3);
		}
	| '-' expr  %prec tUNARYMINUS
		{
		    if ($2->kind == EXPR_VAR
			&& ($2->e.var.type == TYPE_INT
			    || $2->e.var.type == TYPE_FLOAT)) {
			switch ($2->e.var.type) {
			  case TYPE_INT:
			    $2->e.var.v.num = -$2->e.var.v.num;
			    break;
			  case TYPE_FLOAT:
			    *($2->e.var.v.fnum) = - (*($2->e.var.v.fnum));
			    break;
			  default:
			    break;
			}
		        $$ = $2;
		    } else {
			$$ = alloc_expr(EXPR_NEGATE);
			$$->e.expr = $2;
		    }
		}
	| '!' expr
		{
		    $$ = alloc_expr(EXPR_NOT);
		    $$->e.expr = $2;
		}
	| '~' expr
		{
		    $$ = alloc_expr(EXPR_COMPLEMENT);
		    $$->e.expr = $2;
		}
	| '(' expr ')'
		{ $$ = $2; }
	| '{' arglist '}'
		{
		    $$ = alloc_expr(EXPR_LIST);
		    $$->e.list = $2;
		}
	| '[' maplist ']'
		{
		    $$ = alloc_expr(EXPR_MAP);
		    $$->e.map = $2;
		}
	| '[' ']'
		{
		    /* [] is the expression for an empty map */
		    $$ = alloc_expr(EXPR_MAP);
		    $$->e.map = 0;
		}
	| expr '?' expr '|' expr
		{
		    $$ = alloc_expr(EXPR_COND);
		    $$->e.cond.condition = $1;
		    $$->e.cond.consequent = $3;
		    $$->e.cond.alternate = $5;
		}
	| '`' expr '!' codes default '\''
		{
		    $$ = alloc_expr(EXPR_CATCH);
		    $$->e._catch._try = $2;
		    $$->e._catch.codes = $4;
		    $$->e._catch.except = $5;
		}
	;

dollars_up:
	  /* NOTHING */
		{ dollars_ok++; }
	;

codes:
	  tANY
		{ $$ = 0; }
	| ne_arglist
		{ $$ = $1; }
	;

default:
	  /* NOTHING */
		{ $$ = 0; }
	| tARROW expr
		{ $$ = $2; }
	;

maplist:
	  expr tMAP expr
		{ $$ = alloc_map_list($1, $3); }
	| maplist ',' expr tMAP expr
		{
		    Map_List *this_map = alloc_map_list($3, $5);

		    if ($1) {
			Map_List *tmp = $1;

			while (tmp->next)
			    tmp = tmp->next;
			tmp->next = this_map;
			$$ = $1;
		    } else
			$$ = this_map;
		}
	;

arglist:
	  /* NOTHING */
		{ $$ = 0; }
	| ne_arglist
		{ $$ = $1; }
	;

ne_arglist:
	  expr
		{ $$ = alloc_arg_list(ARG_NORMAL, $1); }
	| '@' expr
		{ $$ = alloc_arg_list(ARG_SPLICE, $2); }
	| ne_arglist ',' expr
		{
		    Arg_List *this_arg = alloc_arg_list(ARG_NORMAL, $3);

		    if ($1) {
			Arg_List *tmp = $1;

			while (tmp->next)
			    tmp = tmp->next;
			tmp->next = this_arg;
			$$ = $1;
		    } else
			$$ = this_arg;
		}
	| ne_arglist ',' '@' expr
		{
		    Arg_List *this_arg = alloc_arg_list(ARG_SPLICE, $4);

		    if ($1) {
			Arg_List *tmp = $1;

			while (tmp->next)
			    tmp = tmp->next;
			tmp->next = this_arg;
			$$ = $1;
		    } else
			$$ = this_arg;
		}
	;

scatter:
	  ne_arglist ',' scatter_item
		{
		    Scatter    *sc = scatter_from_arglist($1);

		    if (sc)
			$$ = add_scatter_item(sc, $3);
		    else
			$$ = $3;
		}
	| scatter ',' scatter_item
		{
		    $$ = add_scatter_item($1, $3);
		}
	| scatter ',' tID
		{
		    $$ = add_scatter_item($1, alloc_scatter(SCAT_REQUIRED,
							    find_id($3), 0));
		}
	| scatter ',' '@' tID
		{
		    $$ = add_scatter_item($1, alloc_scatter(SCAT_REST,
							    find_id($4), 0));
		}
	| scatter_item
		{   $$ = $1;  }
	;

scatter_item:
	  '?' tID
		{
		    $$ = alloc_scatter(SCAT_OPTIONAL, find_id($2), 0);
		}
	| '?' tID '=' expr
		{
		    $$ = alloc_scatter(SCAT_OPTIONAL, find_id($2), $4);
		}
	;

%%

static int              lineno, nerrors, must_rename_keywords;
static Parser_Client    client;
static void            *client_data;
static Names           *local_names;
static int              bytes_name_seen, color_name_seen;

static int
find_id(char *name)
{
    int slot = find_or_add_name(&local_names, name);

    /* Code written before the built-in variable BYTES existed may have
     * a variable of that name, usually spelled `bytes'.  It is the
     * built-in variable now; keeping the spelling the program uses
     * first leaves such code as it was written.  The same goes for
     * COLOR. */
    if (slot == SLOT_BYTES && language_version >= DBV_Unicode
	&& !bytes_name_seen) {
	bytes_name_seen = 1;
	free_str(local_names->names[slot]);
	local_names->names[slot] = str_dup(name);
    } else if (slot == SLOT_COLOR && language_version >= DBV_Source
	       && !color_name_seen) {
	color_name_seen = 1;
	free_str(local_names->names[slot]);
	local_names->names[slot] = str_dup(name);
    }
    dealloc_string(name);
    return slot;
}

static void
yyerror(const char *s)
{
    error(s, 0);
}

static const char *
fmt_error(const char *s, const char *t)
{
    static Stream      *str = 0;

    if (str == 0)
	str = new_stream(100);
    if (t)
	stream_printf(str, "Line %d:  %s%s", lineno, s, t);
    else
	stream_printf(str, "Line %d:  %s", lineno, s);
    return reset_stream(str);
}

static void
error(const char *s, const char *t)
{
    nerrors++;
    (*(client.error))(client_data, fmt_error(s, t));
}

static void
warning(const char *s, const char *t)
{
    if (client.warning)
	(*(client.warning))(client_data, fmt_error(s, t));
    else
	error(s, t);
}

static int unget_buffer[5], unget_count;

/* When a program's source is to be kept, every character the client
 * hands over is collected here.
 */
static Stream  *source_stream = 0;
static int      keeping_source = 0;

static int
lex_getc(void)
{
    if (unget_count > 0)
	return unget_buffer[--unget_count];
    else {
	int c = (*(client.getch))(client_data);

	if (keeping_source && c != EOF)
	    stream_add_char(source_stream, c);
	return c;
    }
}

static void
lex_ungetc(int c)
{
    unget_buffer[unget_count++] = c;
}

static Stream  *token_stream = 0;

static int
hex_digit(int c)
{
    return c >= '0' && c <= '9' ? c - '0'
	 : c >= 'a' && c <= 'f' ? c - 'a' + 10
	 : c >= 'A' && c <= 'F' ? c - 'A' + 10
	 : -1;
}

/* Adds the character with code CP to the token, as UTF-8. */
static void
lex_add_char_code(unsigned cp)
{
    if (cp < 0x80)
	stream_add_char(token_stream, cp);
    else if (cp < 0x800) {
	stream_add_char(token_stream, 0xC0 | (cp >> 6));
	stream_add_char(token_stream, 0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
	stream_add_char(token_stream, 0xE0 | (cp >> 12));
	stream_add_char(token_stream, 0x80 | ((cp >> 6) & 0x3F));
	stream_add_char(token_stream, 0x80 | (cp & 0x3F));
    } else {
	stream_add_char(token_stream, 0xF0 | (cp >> 18));
	stream_add_char(token_stream, 0x80 | ((cp >> 12) & 0x3F));
	stream_add_char(token_stream, 0x80 | ((cp >> 6) & 0x3F));
	stream_add_char(token_stream, 0x80 | (cp & 0x3F));
    }
}

/* Handles the character C after a backslash in a string literal, if it
 * starts one of these escapes:
 *   \n \r \t \e \0     newline, return, tab, escape, NUL
 *   \xHH               the character with that code (two hex digits)
 *   \u{H...}           the character with that code (one to six digits)
 * Returns true if it did.  Any other character stands for itself, as it
 * always has (`\"' and `\\' in particular).
 */
static int
lex_string_escape(int c)
{
    switch (c) {
    case 'n':
	stream_add_char(token_stream, '\n');
	return 1;
    case 'r':
	stream_add_char(token_stream, '\r');
	return 1;
    case 't':
	stream_add_char(token_stream, '\t');
	return 1;
    case 'e':
	stream_add_char(token_stream, 0x1B);
	return 1;
    case '0':
	stream_add_char(token_stream, '\0');
	return 1;
    case 'x':
	{
	    int c1 = lex_getc();
	    int h1 = hex_digit(c1);
	    int c2 = h1 >= 0 ? lex_getc() : EOF;
	    int h2 = h1 >= 0 ? hex_digit(c2) : -1;

	    if (h2 < 0) {
		yyerror("Invalid \\x escape in string: expected two "
			"hexadecimal digits");
		if (h1 >= 0)
		    lex_ungetc(c2);
		else
		    lex_ungetc(c1);
	    } else
		lex_add_char_code(h1 * 16 + h2);
	    return 1;
	}
    case 'u':
	{
	    unsigned cp = 0;
	    int digits = 0;
	    int d = lex_getc();

	    if (d == '{') {
		while (hex_digit(d = lex_getc()) >= 0 && digits < 7) {
		    cp = cp * 16 + hex_digit(d);
		    digits++;
		}
	    }
	    if (d != '}' || digits < 1 || digits > 6 || cp > 0x10FFFF
		|| (cp >= 0xD800 && cp <= 0xDFFF)) {
		yyerror("Invalid \\u escape in string: expected \\u{...} "
			"with the hexadecimal code of a character");
		if (d != '}')
		    lex_ungetc(d);
	    } else
		lex_add_char_code(cp);
	    return 1;
	}
    default:
	return 0;
    }
}

/* The rest of a bytes literal, after `b"'.  Every element is one byte:
 * a printable ASCII character or an escape.  `\xHH' is the byte HH.
 */
static int
lex_bytes_literal(void)
{
    int c;

    while (1) {
	c = lex_getc();
	if (c == '"')
	    break;
	if (c == '\n' || c == EOF) {
	    yyerror("Missing quote");
	    break;
	}
	if (c >= 0x80) {
	    yyerror("Bytes literal may only contain ASCII characters; "
		    "write other bytes as \\xHH");
	    continue;
	}
	if (c == '\\') {
	    c = lex_getc();
	    switch (c) {
	    case 'n': c = '\n'; break;
	    case 'r': c = '\r'; break;
	    case 't': c = '\t'; break;
	    case 'e': c = 0x1B; break;
	    case '0': c = '\0'; break;
	    case 'x':
		{
		    int c1 = lex_getc();
		    int h1 = hex_digit(c1);
		    int c2 = h1 >= 0 ? lex_getc() : EOF;
		    int h2 = h1 >= 0 ? hex_digit(c2) : -1;

		    if (h2 < 0) {
			yyerror("Invalid \\x escape in bytes literal: "
				"expected two hexadecimal digits");
			lex_ungetc(h1 >= 0 ? c2 : c1);
			continue;
		    }
		    c = h1 * 16 + h2;
		}
		break;
	    case 'u':
		yyerror("\\u is not allowed in a bytes literal");
		continue;
	    case '\n':
	    case EOF:
		yyerror("Missing quote");
		goto done;
	    default:
		if (c >= 0x80) {
		    yyerror("Bytes literal may only contain ASCII "
			    "characters; write other bytes as \\xHH");
		    continue;
		}
		break;
	    }
	}
	stream_add_char(token_stream, c);
    }
  done:
    {
	int len = stream_length(token_stream);

	yylval.string = alloc_bytes(reset_stream(token_stream), len);
    }
    return tBYTES;
}

static int
follow(int expect, int ifyes, int ifno)     /* look ahead for >=, etc. */
{
    int c = lex_getc();

    if (c == expect)
	return ifyes;
    lex_ungetc(c);
    return ifno;
}

static int
check_two_dots(void)     /* look ahead for .. but don't consume */
{
    int c1 = lex_getc();
    int c2 = lex_getc();

    lex_ungetc(c2);
    lex_ungetc(c1);

    return c1 == '.' && c2 == '.';
}


static int next_token(void);

/* `lineno' counts every newline of the text, so that it is the line a
 * token is on: tokens do not span lines.
 */
static int
yylex(void)
{
    int token = next_token();

    yylloc.first_line = yylloc.last_line = lineno;
    return token;
}

static int
next_token(void)
{
    int c;

    reset_stream(token_stream);

start_over:

    do {
	c = lex_getc();
	if (c == '\n') lineno++;
    } while (isspace(c));

    if (c == '/') {
	c = lex_getc();
	if (c == '*') {
	    for (;;) {
		c = lex_getc();
		if (c == '*') {
		    c = lex_getc();
		    if (c == '/')
			goto start_over;
		}
		if (c == '\n')
		    lineno++;
		if (c == EOF) {
		    yyerror("End of program while in a comment");
		    return c;
		}
	    }
	} else {
	    lex_ungetc(c);
	    return '/';
	}
    }

    if (c == '#') {
	int            negative = 0;
	Objid          oid = 0;

	c = lex_getc();
	if (c == '-') {
	    negative = 1;
	    c = lex_getc();
	}
	if (!isdigit(c)) {
	    yyerror("Malformed object number");
	    lex_ungetc(c);
	    return 0;
	}
	do {
	    oid = oid * 10 + (c - '0');
	    c = lex_getc();
	} while (isdigit(c));
	lex_ungetc(c);

	yylval.object = negative ? -oid : oid;
	return tOBJECT;
    }

    if (isdigit(c) || (c == '.'  &&  language_version >= DBV_Float)) {
	int	n = 0;
	int	type = tINTEGER;

	while (isdigit(c)) {
	    n = n * 10 + (c - '0');
	    stream_add_char(token_stream, c);
	    c = lex_getc();
	}

	if (language_version >= DBV_Float && c == '.') {
	    /* maybe floating-point (but maybe `..') */
	    int cc;

	    lex_ungetc(cc = lex_getc()); /* peek ahead */
	    if (isdigit(cc)) {  /* definitely floating-point */
		type = tFLOAT;
		do {
		    stream_add_char(token_stream, c);
		    c = lex_getc();
		} while (isdigit(c));
	    } else if (stream_length(token_stream) == 0) {
		/* no digits before or after `.'; not a number at all */
		goto normal_dot;
	    } else if (cc != '.') {
		/* some digits before dot, not `..' */
		type = tFLOAT;
		stream_add_char(token_stream, c);
		c = lex_getc();
	    }
	}

	if (language_version >= DBV_Float && (c == 'e' || c == 'E')) {
	    /* better be an exponent */
	    type = tFLOAT;
	    stream_add_char(token_stream, c);
	    c = lex_getc();
	    if (c == '+' || c == '-') {
		stream_add_char(token_stream, c);
		c = lex_getc();
	    }
	    if (!isdigit(c)) {
		yyerror("Malformed floating-point literal");
		lex_ungetc(c);
		return 0;
	    }
	    do {
		stream_add_char(token_stream, c);
		c = lex_getc();
	    } while (isdigit(c));
	}
	
	lex_ungetc(c);

	if (type == tINTEGER)
	    yylval.integer = n;
	else {
	    double	d;
	    
	    d = strtod(reset_stream(token_stream), 0);
	    if (!IS_REAL(d)) {
		yyerror("Floating-point literal out of range");
		d = 0.0;
	    }
	    yylval.real = alloc_float(d);
	}
	return type;
    }
    
    if (c == '$') {
	/* $#... is a colour literal: `$' cannot be followed by an object
	 * number in any other way.
	 */
	int c2 = lex_getc();

	if (c2 == '#') {
	    uint32_t color = 0;

	    for (c2 = lex_getc(); isalnum(c2) || c2 == '_'; c2 = lex_getc())
		stream_add_char(token_stream, c2);
	    lex_ungetc(c2);
	    if (!color_parse(stream_contents(token_stream),
			     stream_length(token_stream), &color))
		yyerror("Malformed color");
	    reset_stream(token_stream);
	    yylval.integer = color;
	    return tCOLOR;
	}
	lex_ungetc(c2);
	return c;
    }

    if (c == 'b') {
	/* b"..." is a bytes literal */
	int c2 = lex_getc();

	if (c2 == '"')
	    return lex_bytes_literal();
	lex_ungetc(c2);
    }

    if (isalpha(c) || c == '_') {
	char	       *buf;
	Keyword	       *k;

	stream_add_char(token_stream, c);
	while (isalnum(c = lex_getc()) || c == '_')
	    stream_add_char(token_stream, c);
	lex_ungetc(c);
	buf = reset_stream(token_stream);

	k = find_keyword(buf);
	if (k) {
	    if (k->version <= language_version) {
		int	t = k->token;

		if (t == tERROR)
		    yylval.error = k->error;
		return t;
	    } else {  /* New keyword being used as an identifier */
		if (!must_rename_keywords)
		    warning("Renaming old use of new keyword: ", buf);
		must_rename_keywords = 1;
	    }
	}
	
	yylval.string = alloc_string(buf);
	return tID;
    }

    if (c == '"') {
	while(1) {
	    c = lex_getc();
	    if (c == '"')
		break;
	    if (c == '\\') {
		c = lex_getc();
		if (c != '\n' && c != EOF && lex_string_escape(c))
		    continue;
	    }
	    if (c == '\n' || c == EOF) {
		yyerror("Missing quote");
		break;
	    }
	    stream_add_char(token_stream, c);
	}
	{
	    int len = stream_length(token_stream);

	    yylval.string = alloc_string(reset_stream(token_stream), len);
	}
	return tSTRING;
    }

    switch(c) {
      case '^':         return check_two_dots() ? '^'
			     : follow('.', tBITXOR, '^');
      case '>':         return follow('>', 1, 0) ? tBITSHR
			     : follow('=', tGE, '>');
      case '<':         return follow('<', 1, 0) ? tBITSHL
			     : follow('=', tLE, '<');
      case '=':         return follow('=', 1, 0) ? tEQ
			     : follow('>', tARROW, '=');
      case '|':         return follow('.', 1, 0) ? tBITOR
			     : follow('|', tOR, '|');
      case '&':         return follow('.', 1, 0) ? tBITAND
			     : follow('&', tAND, '&');
      case '-':         return follow('>', tMAP, '-');
      case '!':         return follow('=', tNE, '!');
      normal_dot:
      case '.':         return follow('.', tTO, '.');
      default:          return c;
    }
}

static Scatter *
add_scatter_item(Scatter *first, Scatter *last)
{
    Scatter    *tmp = first;

    while (tmp->next)
	tmp = tmp->next;
    tmp->next = last;

    return first;
}

static Scatter *
scatter_from_arglist(Arg_List *a)
{
    Scatter    *sc = 0, **scp;
    Arg_List   *anext;

    for (scp = &sc; a; a = anext, scp = &((*scp)->next)) {
	if (a->expr->kind == EXPR_ID) {
	    *scp = alloc_scatter(a->kind == ARG_NORMAL ? SCAT_REQUIRED
						       : SCAT_REST,
				 a->expr->e.id, 0);
	    anext = a->next;
	    dealloc_node(a->expr);
	    dealloc_node(a);
	} else {
	    yyerror("Scattering assignment targets must be simple variables.");
	    return 0;
	}
    }

    return sc;
}

static void
vet_scatter(Scatter *sc)
{
    int seen_rest = 0, count = 0;

    for (; sc; sc = sc->next) {
	if (sc->kind == SCAT_REST) {
	    if (seen_rest)
		yyerror("More than one `@' target in scattering assignment.");
	    else
		seen_rest = 1;
	}
	count++;
    }

    if (count > 255)
	yyerror("Too many targets in scattering assignment.");
}

struct loop_entry {
    struct loop_entry  *next;
    const char         *name;
    int                 is_barrier;
};

static struct loop_entry *loop_stack;

static void
push_loop_name(const char *name)
{
    struct loop_entry *entry = (struct loop_entry *)mymalloc(sizeof(struct loop_entry), M_AST);

    entry->next = loop_stack;
    entry->name = (name ? strdup(name) : 0);
    entry->is_barrier = 0;
    loop_stack = entry;
}

static void
pop_loop_name(void)
{
    if (!loop_stack)
	errlog("PARSER: Empty loop stack in POP_LOOP_NAME!\n");
    else if (loop_stack->is_barrier)
	errlog("PARSER: Tried to pop loop-scope barrier!\n");
    else {
	struct loop_entry      *entry = loop_stack;

	loop_stack = loop_stack->next;
	if (entry->name)
	    free((void *) entry->name);
	myfree(entry, M_AST);
    }
}

static void
suspend_loop_scope(void)
{
    struct loop_entry *entry = (struct loop_entry *)mymalloc(sizeof(struct loop_entry), M_AST);

    entry->next = loop_stack;
    entry->name = 0;
    entry->is_barrier = 1;
    loop_stack = entry;
}

static void
resume_loop_scope(void)
{
    if (!loop_stack)
	errlog("PARSER: Empty loop stack in RESUME_LOOP_SCOPE!\n");
    else if (!loop_stack->is_barrier)
	errlog("PARSER: Tried to resume non-loop-scope barrier!\n");
    else {
	struct loop_entry      *entry = loop_stack;

	loop_stack = loop_stack->next;
	myfree(entry, M_AST);
    }
}

static void
check_loop_name(const char *name, enum loop_exit_kind kind)
{
    struct loop_entry  *entry;

    if (!name) {
	if (!loop_stack  ||  loop_stack->is_barrier) {
	    if (kind == LOOP_BREAK)
		yyerror("No enclosing loop for `break' statement");
	    else
		yyerror("No enclosing loop for `continue' statement");
	}
	return;
    }

    for (entry = loop_stack; entry && !entry->is_barrier; entry = entry->next)
	if (entry->name  &&  mystrcasecmp(entry->name, name) == 0)
	    return;

    if (kind == LOOP_BREAK)
	error("Invalid loop name in `break' statement: ", name);
    else
	error("Invalid loop name in `continue' statement: ", name);
}

/* The line of the source for each line of the decompiled listing: walk
 * the tree the parser built (SRC, which has the lines) alongside the
 * tree decompiled from the finished program (DEC), in the order in which
 * the listing is printed and `find_line_number()' counts.  False if the
 * two trees do not have the same shape.
 */
static int
match_lines(Stmt *src, Stmt *dec, Stream *lines)
{
#define LINE(n) do { unsigned _n = (n); \
		     stream_add_bytes(lines, (const char *) &_n, sizeof(_n)); \
		} while (0)

    for (; src && dec; src = src->next, dec = dec->next) {
	if (src->kind != dec->kind)
	    return 0;

	switch (src->kind) {
	case STMT_COND:
	    {
		Cond_Arm *a = src->s.cond.arms, *b = dec->s.cond.arms;

		for (; a && b; a = a->next, b = b->next) {
		    LINE(a->lineno);
		    if (!match_lines(a->stmt, b->stmt, lines))
			return 0;
		}
		if (a || b
		    || !src->s.cond.otherwise != !dec->s.cond.otherwise)
		    return 0;
		if (src->s.cond.otherwise) {
		    LINE(src->s.cond.else_lineno);
		    if (!match_lines(src->s.cond.otherwise,
				     dec->s.cond.otherwise, lines))
			return 0;
		}
		LINE(src->end_lineno);
	    }
	    break;
	case STMT_LIST:
	    LINE(src->lineno);
	    if (!match_lines(src->s.list.body, dec->s.list.body, lines))
		return 0;
	    LINE(src->end_lineno);
	    break;
	case STMT_RANGE:
	    LINE(src->lineno);
	    if (!match_lines(src->s.range.body, dec->s.range.body, lines))
		return 0;
	    LINE(src->end_lineno);
	    break;
	case STMT_WHILE:
	    LINE(src->lineno);
	    if (!match_lines(src->s.loop.body, dec->s.loop.body, lines))
		return 0;
	    LINE(src->end_lineno);
	    break;
	case STMT_FORK:
	    LINE(src->lineno);
	    if (!match_lines(src->s.fork.body, dec->s.fork.body, lines))
		return 0;
	    LINE(src->end_lineno);
	    break;
	case STMT_EXPR:
	case STMT_RETURN:
	case STMT_BREAK:
	case STMT_CONTINUE:
	    LINE(src->lineno);
	    break;
	case STMT_TRY_EXCEPT:
	    {
		Except_Arm *a = src->s._catch.excepts;
		Except_Arm *b = dec->s._catch.excepts;

		LINE(src->lineno);
		if (!match_lines(src->s._catch.body, dec->s._catch.body,
				 lines))
		    return 0;
		for (; a && b; a = a->next, b = b->next) {
		    LINE(a->lineno);
		    if (!match_lines(a->stmt, b->stmt, lines))
			return 0;
		}
		if (a || b)
		    return 0;
		LINE(src->end_lineno);
	    }
	    break;
	case STMT_TRY_FINALLY:
	    LINE(src->lineno);
	    if (!match_lines(src->s.finally.body, dec->s.finally.body, lines))
		return 0;
	    LINE(src->s.finally.handler_lineno);
	    if (!match_lines(src->s.finally.handler, dec->s.finally.handler,
			     lines))
		return 0;
	    LINE(src->end_lineno);
	    break;
	default:
	    return 0;
	}
    }
    return !src && !dec;
#undef LINE
}

static void
set_line_map(Program *prog, Stmt *src)
{
    Stream *lines = new_stream(256);
    Stmt *dec = decompile_program(prog, MAIN_VECTOR);

    if (match_lines(src, dec, lines) && stream_length(lines) > 0) {
	int size = stream_length(lines);

	prog->num_lines = size / sizeof(unsigned);
	prog->line_map = (unsigned *) mymalloc(size, M_PROGRAM);
	memcpy(prog->line_map, stream_contents(lines), size);
    }
    free_stmt(dec);
    free_stream(lines);
}

Program *
parse_program_with_source(DB_Version version, Parser_Client c, void *data)
{
    Program *prog;

    if (source_stream == 0)
	source_stream = new_stream(1024);
    reset_stream(source_stream);
    keeping_source = 1;
    prog = parse_program(version, c, data);
    keeping_source = 0;
    if (prog) {
	/* The source is whole lines. */
	int len = stream_length(source_stream);

	if (len > 0 && stream_contents(source_stream)[len - 1] != '\n')
	    stream_add_char(source_stream, '\n');
	prog->source = str_new(stream_contents(source_stream),
			       stream_length(source_stream));
	prog->has_source = true;
    }
    reset_stream(source_stream);
    return prog;
}

Program *
parse_program(DB_Version version, Parser_Client c, void *data)
{
    extern int  yyparse();
    Program    *prog;

    if (token_stream == 0)
	token_stream = new_stream(1024);
    unget_count = 0;
    nerrors = 0;
    must_rename_keywords = 0;
    lineno = 1;
    client = c;
    client_data = data;
    local_names = new_builtin_names(version);
    dollars_ok = 0; /* true when the special symbols `^' and `$' are valid */
    loop_stack = 0;
    language_version = version;
    bytes_name_seen = color_name_seen = 0;

    begin_code_allocation();
    yyparse();
    end_code_allocation(nerrors > 0);
    if (loop_stack) {
	if (nerrors == 0)
	    errlog("PARSER: Non-empty loop-scope stack!\n");
	while (loop_stack) {
	    struct loop_entry *entry = loop_stack;

	    loop_stack = loop_stack->next;
	    if (entry->name)
		free((void *) entry->name);
	    myfree(entry, M_AST);
	}
    }

    if (nerrors == 0) {
	if (must_rename_keywords) {
	    /* One or more new keywords were used as identifiers in this code,
	     * possibly as local variable names (but maybe only as property or
	     * verb names).  Such local variables must be renamed to avoid a
	     * conflict in the new world.  We just add underscores to the end
	     * until it stops conflicting with any other local variable.
	     */
	    unsigned i;

	    for (i = first_user_slot(version); i < local_names->size; i++) {
		Str	name = local_names->names[i];
	    
		if (find_keyword(name.data())) { /* Got one... */
		    stream_add_str(token_stream, name);
		    do {
			stream_add_char(token_stream, '_');
		    } while (find_name(local_names,
				       stream_contents(token_stream)) >= 0);
		    free_str(name);
		    local_names->names[i] =
			str_from_stream(token_stream);
		}
	    }
	}

	prog = generate_code(prog_start, version);
	prog->num_var_names = local_names->size;
	prog->var_names = local_names->names;

	myfree(local_names, M_NAMES);
	if (keeping_source)
	    set_line_map(prog, prog_start);
	free_stmt(prog_start);

	return prog;
    } else {
	free_names(local_names);
	return 0;
    }
}

struct parser_state {
    Var         code;           /* a list of strings */
    int         cur_string;     /* which string? */
    int         cur_char;       /* which character in that string? */
    Var         errors;         /* a list of strings */
};

static void
my_error(void *data, const char *msg)
{
    struct parser_state *state = (struct parser_state *) data;
    Var                 v;

    v.type = TYPE_STR;
    v.v.str = str_dup(msg);
    state->errors = listappend(state->errors, v);
}

static int
my_getc(void *data)
{
    struct parser_state *state = (struct parser_state *) data;
    Var                 code;
    char                c;

    code = state->code;
    if (task_timed_out  ||  state->cur_string > code.v.list[0].v.num)
	return EOF;
    else if (state->cur_char
	     >= code.v.list[state->cur_string].v.str.bytes()) {
	state->cur_string++;
	state->cur_char = 0;
	return '\n';
    } else {
	/* as an unsigned char: byte 0xFF is not EOF */
	c = code.v.list[state->cur_string].v.str.data()[state->cur_char++];
	return (unsigned char) c;
    }
}

static Parser_Client list_parser_client = { my_error, 0, my_getc };

Program *
parse_list_as_program(Var code, Var *errors)
{
    struct parser_state state;
    Program            *program;

    state.code = code;
    state.cur_string = 1;
    state.cur_char = 0;
    state.errors = new_list(0);
    program = parse_program(current_db_version, list_parser_client, &state);
    *errors = state.errors;

    return program;
}

Program *
parse_list_as_source(Var code, Var *errors)
{
    struct parser_state state;
    Program            *program;

    state.code = code;
    state.cur_string = 1;
    state.cur_char = 0;
    state.errors = new_list(0);
    program = parse_program_with_source(current_db_version,
					list_parser_client, &state);
    *errors = state.errors;

    return program;
}
