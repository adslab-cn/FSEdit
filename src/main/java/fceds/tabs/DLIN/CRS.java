package fceds.tabs.DLIN;

import fceds.tabs.exceptions.NotImplementedException;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import java.security.SecureRandom;

public class CRS {
    Pairing pairing;
    TupleElement[] u;
    Field[] fields;
    Element P;
    Element r;
    Element s;
    Element alpha;
    Element beta;

    public CRS( Pairing pairing){
        Element p = newNonZeroNonOneElement(pairing.getG1());
        Element alpha = newNonZeroNonOneElement(pairing.getZr());
        Element beta = newNonZeroNonOneElement(pairing.getZr());
        Element r = newNonZeroNonOneElement(pairing.getZr());
        Element s = newNonZeroNonOneElement(pairing.getZr());
        Element u11 = p.mulZn(alpha).getImmutable();
        Element u12 = pairing.getG1().newZeroElement().getImmutable();
        Element u13 = p.duplicate().getImmutable();
        TupleElement u1 = new TupleElement(pairing,pairing.getG1(),u11,u12,u13);

        Element u21 =  pairing.getG1().newZeroElement().getImmutable();
        Element u22 =p.mulZn(beta).getImmutable();
        Element u23 = p.duplicate().getImmutable();
        TupleElement u2 = new TupleElement(pairing,pairing.getG1(),u21,u22,u23);

        final SecureRandom secureRandom = new SecureRandom();
        final int i = secureRandom.nextInt();
//        Element u31;
//        Element u32;
//        Element u33;
        TupleElement u3;
        if (i % 2 == 0) {
            u3 = u1.mulZn(r).add(u2.mulZn(s));
//            u31 = u11.mulZn(r).getImmutable().add( u21.mulZn(s) ).getImmutable();
//            u32 = u12.mulZn(r).getImmutable().add( u22.mulZn(s) ).getImmutable();
//            u33 = u13.mulZn(r).getImmutable().add( u23.mulZn(s) ).getImmutable();
        } else {
            u3 = new TupleElement(pairing, pairing.getG1(),
                    pairing.getG1().newZeroElement().getImmutable(),pairing.getG1().newZeroElement().getImmutable(),p);
            u3 = u1.mulZn(r).add(u2.mulZn(s)).sub(u3);
//            u31 = u11.mulZn(r).getImmutable().add( u21.mulZn(s) ).getImmutable();
//            u32 = u12.mulZn(r).getImmutable().add( u22.mulZn(s) ).getImmutable();
//            u33 = u13.mulZn(r).getImmutable().add( u23.mulZn(s) ).getImmutable().sub(p).getImmutable();
        }
//        TupleElement tu3 = new TupleElement(pairing, pairing.getG2(),u31,u32,u33);
//        boolean rees = tu3.equals(u3);
        this.pairing = pairing;
        this.P = p;
        this.u = new TupleElement[]{u1,u2,u3};
        this.fields = new Field[]{pairing.getGT(),pairing.getG1(),pairing.getG2(),pairing.getZr()};

        //for test
        this.r = r;
        this.s =s;
        this.alpha = alpha;
        this.beta =beta;

    }

    TupleElement iota(final int index, final Element x) {
        if (index != 1 && index != 2) {
            throw new IllegalArgumentException("Index must be 1 or 2.");
        }
        return new TupleElement(pairing,fields[index],
                fields[index].newZeroElement().getImmutable(),fields[index].newZeroElement().getImmutable(),x);
    }

    public NewVector iota(final int index, final Vector xs) {
        final TupleElement[] result = new TupleElement[xs.getLength()];
        for (int i = 0; i < xs.getLength(); i++) {
            result[i] = iota(index, xs.get(i));
        }
        return new NewVector(result);
    }
    public NewVector iota_MME( final Vector xs) {
        TupleElement u =getU_();
        final TupleElement[] result = new TupleElement[xs.getLength()];
        for (int i = 0; i < xs.getLength(); i++) {
            result[i] = u.mulZn(xs.get(i));
        }
        return new NewVector(result);
    }

    public PairingTupleElement iotaT(final ProblemType type, final Element x) {
        switch (type) {
            case PAIRING_PRODUCT:
                Element[][] e = Matrix.zeroE(fields[0],3,3);
                e[2][2] = x;
                return new PairingTupleElement(fields[0],e);
          case QUADRATIC:
              TupleElement tmpX =  getU_().mulZn(x);
              TupleElement tmp1 = getU_().mulZn(fields[3].newOneElement().getImmutable());
              PairingTupleElement res = TupleElement.pair(tmp1,tmpX,pairing);
              return res;

        }
        throw new NotImplementedException("ProblemType not covered: " + type);
    }


    public Matrix getH(int index){
        Element[][] result = Matrix.zeroE(fields[3],3,3);
        switch (index){
            case 1:result[0][1] = fields[3].newOneElement().getImmutable();
                result[1][0] = fields[3].newOneElement().negate().getImmutable();break;//H1
            case 2: result[0][2] = fields[3].newOneElement().getImmutable();
                result[2][0] = fields[3].newOneElement().negate().getImmutable();break;//H2
            case 3: result[1][2] = fields[3].newOneElement().getImmutable();
                result[2][1] = fields[3].newOneElement().negate().getImmutable();break;//H3
        }
        return new Matrix(result);
    }

    public Element getP() {
        return P;
    }

    public NewVector  getU() {
        return new NewVector(u);
    }

    /**
     * used for quadratic equation
     * @return
     */
    public TupleElement getU_() {
        TupleElement TMP =new TupleElement(pairing,pairing.getG1(),pairing.getG1().newZeroElement().getImmutable(),pairing.getG1().newZeroElement().getImmutable(),P);
        TupleElement res =  u[2].add(TMP);
        return  res;
    }
    public NewVector getV() {
        TupleElement[] v = new TupleElement[]{u[0],u[1]};
        return new NewVector(v);
    }

    private static Element newNonZeroNonOneElement(Field field) {
        Element returnElement;
        do {
            returnElement = field.newRandomElement();
        } while (returnElement.isZero() || returnElement.isOne());
        return returnElement.getImmutable();
    }
}
