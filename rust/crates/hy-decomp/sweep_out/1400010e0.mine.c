
float FUN_1400010e0(longlong param_1,float param_2)

{
  float fVar1;
  
  fVar1 = param_2 + *(float *)(param_1 + 8);
  *(float *)(param_1 + 8) = fVar1;
  return fVar1;
}

