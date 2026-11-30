
void destroy_ptd_array(longlong *param_1)

{
  undefined auStackX_10 [8];
  undefined4 auStackX_18 [2];
  undefined4 auStackX_20 [2];
  undefined4 uStack_28;
  undefined4 uStack_24;
  longlong *plStack_20;
  longlong **pplStack_18;
  longlong **pplStack_10;
  
  pplStack_18 = &plStack_20;
  auStackX_18[0] = 5;
  auStackX_20[0] = 5;
  pplStack_10 = &plStack_20;
  uStack_28 = 4;
  uStack_24 = 4;
  plStack_20 = param_1;
  if (*param_1 != 0x140011220) {
    FUN_1400066f0(*param_1);
  }
  FUN_1400066f0(plStack_20[0xe]);
  FUN_1400066f0(plStack_20[0xb]);
  FUN_1400066f0(plStack_20[0xc]);
  FUN_1400066f0(plStack_20[0xd]);
  FUN_1400066f0(plStack_20[9]);
  FUN_1400066f0(plStack_20[10]);
  FUN_1400066f0(plStack_20[0xf]);
  FUN_1400066f0(plStack_20[0x10]);
  FUN_1400066f0(plStack_20[0x78]);
  operator()<>(auStackX_10,auStackX_20,&pplStack_18,auStackX_18);
  operator()<>(auStackX_10,&uStack_24,&pplStack_10,&uStack_28);
  return;
}

