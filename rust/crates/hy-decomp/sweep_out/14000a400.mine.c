
undefined4 common_flush_all(char param_1)

{
  char acStackX_8 [8];
  undefined auStackX_10 [8];
  undefined4 auStackX_18 [2];
  undefined4 auStackX_20 [2];
  undefined4 uStack_28;
  undefined4 uStack_24;
  undefined4 *puStack_20;
  char *pcStack_18;
  undefined4 *puStack_10;
  
  auStackX_20[0] = 0;
  puStack_20 = auStackX_20;
  auStackX_18[0] = 0;
  pcStack_18 = acStackX_8;
  puStack_10 = auStackX_18;
  uStack_28 = 8;
  uStack_24 = 8;
  acStackX_8[0] = param_1;
  FUN_14000a31c(auStackX_10,&uStack_24,&puStack_20,&uStack_28);
  if (acStackX_8[0] != 0) {
    auStackX_18[0] = auStackX_20[0];
  }
  return auStackX_18[0];
}

