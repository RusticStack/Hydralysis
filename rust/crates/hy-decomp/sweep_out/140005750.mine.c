
void _register_onexit_function(undefined8 param_1,undefined8 param_2)

{
  undefined8 uStackX_8;
  undefined8 uStackX_10;
  undefined auStackX_18 [8];
  undefined4 auStackX_20 [2];
  undefined4 auStack_28 [2];
  undefined8 *puStack_20;
  undefined8 *puStack_18;
  
  puStack_20 = &uStackX_8;
  puStack_18 = &uStackX_10;
  auStackX_20[0] = 2;
  auStack_28[0] = 2;
  uStackX_8 = param_1;
  uStackX_10 = param_2;
  operator()<>(auStackX_18,auStack_28,&puStack_20,auStackX_20);
  return;
}

