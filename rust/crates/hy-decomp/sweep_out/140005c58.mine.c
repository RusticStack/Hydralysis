
void construct_ptd_array(undefined8 *param_1)

{
  undefined auStackX_10 [8];
  undefined4 auStackX_18 [2];
  undefined4 auStackX_20 [2];
  undefined4 uStack_38;
  undefined4 uStack_34;
  undefined8 *puStack_30;
  undefined8 uStack_28;
  undefined8 **ppuStack_20;
  undefined8 **ppuStack_18;
  undefined8 *puStack_10;
  
  ppuStack_20 = &puStack_30;
  auStackX_18[0] = 5;
  auStackX_20[0] = 5;
  ppuStack_18 = &puStack_30;
  puStack_10 = &uStack_28;
  uStack_38 = 4;
  uStack_34 = 4;
  uStack_28 = 0x14001b468;
  *(undefined4 *)(param_1 + 5) = 1;
  *param_1 = 0x140011220;
  *(undefined4 *)(param_1 + 0x75) = 1;
  param_1[0x11] = 0x14001a0d0;
  *(undefined2 *)((longlong)param_1 + 0xbc) = 0x43;
  *(undefined2 *)((longlong)param_1 + 0x1c2) = 0x43;
  param_1[0x74] = 0;
  puStack_30 = param_1;
  operator()<>(auStackX_10,auStackX_20,&ppuStack_20,auStackX_18);
  operator()<>(auStackX_10,&uStack_34,&ppuStack_18,&uStack_38);
  return;
}

