
uint FUN_140008800(void)

{
  longlong unaff_GS_OFFSET;
  
  return *(uint *)(*(longlong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 0x60) + 0xbc) >> 8 &
         0xffff01;
}

