
undefined8 __acrt_allocate_buffer_for_argv(qword param_1,qword param_2,qword param_3)

{
  undefined8 uVar1;
  
  if ((param_1 < 0x1fffffffffffffff) && (param_2 < 0xffffffffffffffff / param_3)) {
    if (param_2 * param_3 < ~(param_1 * 8)) {
      uVar1 = _calloc_base(param_1 * 8 + param_2 * param_3,1);
      FUN_1400066f0(0);
      return uVar1;
    }
  }
  return 0;
}

