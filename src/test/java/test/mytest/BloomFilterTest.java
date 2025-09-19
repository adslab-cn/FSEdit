package test.mytest;

import fsedit.pes.BloomFilter_guava;
import junit.framework.TestCase;

public class BloomFilterTest  extends TestCase {
    public void  test1() {
//        int size = 1000;
//        double fpp= 0.001;
        int[] expectedInsertions = new int[]{1000,2000,3000,4000,5000};
        double[] fpp = new double[]{0.001,0.0001};
//        BitSet ss  =new BitSet(14377);//hash 10
//        int numBits = optimalNumOfBits(expectedInsertions, fpp) //根据误判率和元素数量计算出比特向量长度
//        int numHashFunctions = optimalNumOfHashFunctions(expectedInsertions, numBits) //根据元素数量和比特向量长度计算出散列函数数量
//        new BloomFilter<T>(new BitArray(numBits), numHashFunctions, funnel, strategy) //返回布隆过滤器对象
        BloomFilter_guava bloomFilter;
        for(int i=0;i<fpp.length;i++){
            System.out.println("fpp: "+fpp[i]);
            for(int j=0;j<expectedInsertions.length;j++){
                bloomFilter = new BloomFilter_guava(expectedInsertions[j],fpp[i]);
                int numBits = bloomFilter.getNumBits();
                int numHashFunctions =bloomFilter.getNumHashFunctions();
                System.out.println("numBits: "+numBits+"  ,numHashFunctions: "+numHashFunctions);
            }
        }

//        bloomFilter = new BloomFilter_guava(size,fpp);
//        BloomFilter<String> bloomFilter =BloomFilter.create(Funnels.stringFunnel(Charset.defaultCharset()), size, fpp);

//        bloomFilter.
//        long numBits = optimalNumOfBits(size, fpp);
//        int numHashFunctions = optimalNumOfHashFunctions(size, numBits);
//        int x=2;
    }
     int optimalNumOfHashFunctions(long n, long m) {
        // (m / n) * log(2), but avoid truncation due to division!
        return Math.max(1, (int) Math.round((double) m / n * Math.log(2)));
    }

     long optimalNumOfBits(long n, double p) {
        if (p == 0) {
            p = Double.MIN_VALUE;
        }
        return (long) (-n * Math.log(p) / (Math.log(2) * Math.log(2)));
    }
}
