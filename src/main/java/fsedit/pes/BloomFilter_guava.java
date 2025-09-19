package fsedit.pes;

import com.google.common.hash.*;
import lombok.Getter;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;

@Getter
public class BloomFilter_guava {
    int expectedInsertions;//= 1000;
    double fpp;//= 0.001;

    int numBits;
    int numHashFunctions;

    public BloomFilter_guava(int expectedInsertions, double fpp) {
        this.expectedInsertions = expectedInsertions;
        this.fpp = fpp;
        this.numBits = optimalNumOfBits(expectedInsertions, fpp);
        this.numHashFunctions = optimalNumOfHashFunctions(expectedInsertions, this.numBits);
    }

    static int optimalNumOfHashFunctions(long n, long m) {
        // (m / n) * log(2), but avoid truncation due to division!
        return Math.max(1, (int) Math.round((double) m / n * Math.log(2)));
    }

    static int optimalNumOfBits(long n, double p) {
        if (p == 0) {
            p = Double.MIN_VALUE;
        }
        return (int) (-n * Math.log(p) / (Math.log(2) * Math.log(2)));
    }

    /**
     * 计算经过多个函数处理之后数据的偏移数组
     *
     * @param value
     * @return
     */
    public List<Integer> hash(byte[] value) {//MURMUR128_MITZ_32策略
        List<Integer> offset = new ArrayList<>();
        int bitSize = numBits;
        long hash64 = Hashing.murmur3_128().hashBytes(value).asLong();
        int hash1 = (int) hash64;
        int hash2 = (int) (hash64 >>> 32);
        for (int i = 1; i <= numHashFunctions; i++) {
//            long hash = (combinedHash & 9223372036854775807L) % bitSize;
            int combinedHash = (hash1 + i * hash2) %  bitSize;
            if (combinedHash < 0) {
                combinedHash = ~combinedHash;
            }
            offset.add(combinedHash);
        }
        return offset;
    }


    /**
     * 计算经过多个函数处理之后数据的偏移数组
     *
     * @param value
     * @return
     */
    public List<Integer> put(byte[] value, BitSet bits) {//MURMUR128_MITZ_32策略
        List<Integer> offset = new ArrayList<>();
        int bitSize = numBits;
        long hash64 = Hashing.murmur3_128().hashBytes(value).asLong();
        int hash1 = (int) hash64;
        int hash2 = (int) (hash64 >>> 32);
        for (int i = 1; i <= numHashFunctions; i++) {
//            long hash = (combinedHash & 9223372036854775807L) % bitSize;
            int combinedHash = (hash1 + i * hash2) %  bitSize;
            if (combinedHash < 0) {
                combinedHash = ~combinedHash;
            }
            offset.add(combinedHash);
            bits.set(combinedHash, true);

        }
        return offset;
    }

    public Boolean mightContain(byte[] object, BitSet bits) {
        int bitSize = numBits;//bits.bitSize();
        long hash64 = Hashing.murmur3_128().hashBytes(object).asLong();
        int hash1 = (int) hash64;
        int hash2 = (int) (hash64 >>> 32);

        for (int i = 1; i <= numHashFunctions; ++i) {
            int combinedHash = (hash1 + i * hash2) % bitSize;
            if (combinedHash < 0) {
                combinedHash = ~combinedHash;
            }
            if (!bits.get(combinedHash)) {
                return false;
            }
        }
        return true;
    }


    /**
     * 计算经过多个函数处理之后数据的偏移数组
     *
     * @param value
     * @return
     */
    public List<Integer> hash(byte[] value, Funnel<CharSequence> funnel, int numHashFunctions, BitArray bits) {//MURMUR128_MITZ_32策略
        List<Integer> offset = new ArrayList<>();
        long bitSize = numBits;
        long hash64 = Hashing.murmur3_128().hashBytes(value).asLong();
        int hash1 = (int) hash64;
        int hash2 = (int) (hash64 >>> 32);

        Boolean bitsChanged = false;
        for (int i = 1; i <= numHashFunctions; i++) {
//            long hash = (combinedHash & 9223372036854775807L) % bitSize;
            int combinedHash = (hash1 + i * hash2);
            offset.add(combinedHash);
            if (combinedHash < 0) {
                combinedHash = ~combinedHash;
            }
            bitsChanged |= bits.set((long) combinedHash % bitSize);
        }
        return offset;
    }

    public <T> boolean mightContain(byte[] object, Funnel<? super T> funnel, int numHashFunctions, BitArray bits) {
        long bitSize = numBits;//bits.bitSize();
        long hash64 = Hashing.murmur3_128().hashBytes(object).asLong();
        int hash1 = (int) hash64;
        int hash2 = (int) (hash64 >>> 32);

        for (int i = 1; i <= numHashFunctions; ++i) {
            int combinedHash = (hash1 + i * hash2);
            if (combinedHash < 0) {
                combinedHash = ~combinedHash;
            }

            if (!bits.get((long) combinedHash % bitSize)) {
                return false;
            }
        }
        return true;
    }

    public static void main(String[] args) {
        BloomFilter_guava bloomFilter = new BloomFilter_guava(1000, 0.001);
        String msg = "hello";
        String msg1 = "hello1";
        BitSet B = new BitSet((int) bloomFilter.getNumBits());
        List<Integer> index = bloomFilter.put(msg.getBytes(), B);
        Boolean re = bloomFilter.mightContain(msg.getBytes(), B);
        Boolean re1 = bloomFilter.mightContain(msg1.getBytes(), B);
        int x = 2;
    }
}
