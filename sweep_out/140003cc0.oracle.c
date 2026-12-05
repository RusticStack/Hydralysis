
undefined8 * FUN_140003cc0(undefined8 *param_1,uint param_2)

{
  *param_1 = std::exception::vftable;
  FUN_140004460(param_1 + 1);
  if ((param_2 & 1) != 0) {
    thunk_FUN_1400066f0(param_1);
  }
  return param_1;
}

