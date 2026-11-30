
undefined2 FUN_14000d700(undefined2 param_1)

{
  int iVar1;
  undefined2 auStackX_8 [4];
  undefined4 auStackX_10 [6];
  
  auStackX_8[0] = param_1;
  iVar1 = __dcrt_lowio_ensure_console_output_initialized();
  if (iVar1 != 0) {
    auStackX_10[0] = 0;
    iVar1 = __dcrt_write_console(auStackX_8,1,auStackX_10);
    if (iVar1 != 0) {
      return auStackX_8[0];
    }
  }
  return 0xffff;
}

