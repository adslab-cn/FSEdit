package fsedit.pes;

import com.google.common.math.LongMath;
import com.google.common.primitives.Ints;

import java.math.RoundingMode;

public class BitArray {
    long[] data;
    long bitCount;

    public BitArray(long bits) {
        //对于长度为m的位向量来说，对应的long数组的长度应为m/64向上取整。
        this.data = new long[Ints.checkedCast(LongMath.divide(bits, 64, RoundingMode.CEILING))];
    }

    boolean set(long index) {
        if (!get(index)) {
            data[(int) (index >>> 6)] |= (1L << index);
            bitCount++;
            return true;
        }
        return false;
    }

    boolean get(long index) {
        return (data[(int) (index >>> 6)] & (1L << index)) != 0;
    }
}

