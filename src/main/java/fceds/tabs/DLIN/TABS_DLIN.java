package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.Getter;
import lombok.Setter;

@Setter
@Getter
public class TABS_DLIN {
    CRS crs;
    Pairing pairing;

    public TABS_DLIN(Pairing pairing) {
        this.pairing = pairing;
        this.crs = new CRS(pairing);
    }

    public SingleProof_DLIN generateProof_PPE(final Statement statement, Vector Y, final Matrix S,NewVector D) {
        NewVector theta;
        if (S != null) {
            theta = S.getTranspose().mulZn(crs.iota(1, statement.getA()));
            if (statement.getGamma() != null) {
                Matrix matrix = statement.getGamma().add( statement.getGamma().getTranspose() );
                theta = theta.add(
                        S.getTranspose().multiply( matrix ).mulZn(crs.iota(1,Y)) )
                        .add( S.getTranspose().multiply( statement.getGamma() ).multiply(S).mulZn(crs.getU()));
            }

        } else {
            theta = new NewVector();
        }
        return new SingleProof_DLIN(null,D,theta);
    }

    public boolean verify_PPE(  final Statement statement, final SingleProof_DLIN singleProof) {
        PairingTupleElement lhs;
        PairingTupleElement rhs;
        if(statement.getGamma() != null){//used for symmetric
            if (statement.getA().getLength() != 0) {
                NewVector tmp = crs.iota(1, statement.getA());
                lhs = tmp.pairInB(singleProof.getD(),crs.pairing,true);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }
            lhs = lhs.add( singleProof.getD().pairInB( statement.getGamma().mulZn(singleProof.getD()), crs.pairing,true ));//QuarticElement元素的加法，对应位置相加
            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
                    .add( crs.getU().pairInB( singleProof.getTheta(), crs.pairing,true ) );
        }else {//used for aysmmetric
            if (statement.getA().getLength() != 0) {
                NewVector tmp = crs.iota(1, statement.getA());
                lhs = tmp.pairInB(singleProof.getD(),crs.pairing,false);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
                lhs = new PairingTupleElement(pairing.getGT(),tmpe);
            }
            rhs = crs.iotaT(ProblemType.PAIRING_PRODUCT, statement.getT())
                    .add( singleProof.getTheta().pairInB( crs.getU(), crs.pairing ,false) );//for test
        }
        return lhs.isEqual(rhs);
    }

    public SingleProof_DLIN generateProof_QE(final Statement statement, Vector X, final Matrix R, NewVector C) {
        NewVector theta;
        if (R != null) {
            theta = R.getTranspose().mulZn(crs.iota_MME(statement.getB()));
            if (statement.getGamma() != null) {
                Matrix matrix = statement.getGamma().add(statement.getGamma().getTranspose());
                theta = theta.add(
                        R.getTranspose().multiply(matrix).mulZn(crs.iota_MME(X)))
                        .add(R.getTranspose().multiply(statement.getGamma()).multiply(R).mulZn(crs.getV()));
            }
        } else {
            theta = new NewVector();
        }
        return new SingleProof_DLIN(C, null, theta);
    }

    public SingleProof_DLIN generateProof_QE_u(final Statement statement, Vector X, final Matrix R, NewVector C) {
        NewVector theta;
        Matrix matrix = statement.getGamma().add(statement.getGamma().getTranspose());
        theta = R.getTranspose().multiply(matrix).mulZn(crs.iota_MME(X))
                .add(R.getTranspose().multiply(statement.getGamma()).multiply(R).mulZn(crs.getV()));
        if (statement.getB() != null) {
            theta = R.getTranspose().mulZn(crs.iota_MME(statement.getB())).add(theta);
        }
        return new SingleProof_DLIN(C, null, theta);
    }

    public boolean verify_QE_u(CRS crs, final Statement statement, final SingleProof_DLIN singleProof) {
        PairingTupleElement lhs;
        PairingTupleElement rhs;
        //used for symmetric
        lhs = singleProof.getC().pairInB(statement.getGamma().mulZn(singleProof.getC()), crs.pairing, true);
        if (statement.getB() != null) {
            NewVector tmp = crs.iota_MME(statement.getB());
            lhs = singleProof.getC().pairInB(tmp, crs.pairing, true).add(lhs);//结果是一个PairingTupleElement元素
        }
        TupleElement tmpX = crs.getU_().mulZn(statement.getT());
        TupleElement tmp1 = crs.getU_().mulZn(pairing.getZr().newOneElement().getImmutable());
        rhs = TupleElement.pair(tmp1, tmpX, pairing);
        rhs = rhs
                .add(crs.getV().pairInB(singleProof.getTheta(), crs.pairing, true));
        return lhs.isEqual(rhs);
    }

    public boolean verify_QE(CRS crs, final Statement statement, final SingleProof_DLIN singleProof) {
        PairingTupleElement lhs;
        PairingTupleElement rhs;
        if (statement.getGamma() != null) {//used for symmetric
            if (statement.getB().getLength() != 0) {
                NewVector tmp = crs.iota_MME(statement.getB());
                lhs = singleProof.getC().pairInB(tmp, crs.pairing, true);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(), 3, 3);
                lhs = new PairingTupleElement(pairing.getGT(), tmpe);
            }
            lhs = lhs.add(singleProof.getC().pairInB(statement.getGamma().mulZn(singleProof.getC()), crs.pairing, true));//QuarticElement元素的加法，对应位置相加

            TupleElement tmpX = crs.getU_().mulZn(statement.getT());
            TupleElement tmp1 = crs.getU_().mulZn(pairing.getZr().newOneElement().getImmutable());
            rhs = TupleElement.pair(tmp1, tmpX, pairing);
            rhs = rhs
                    .add(crs.getV().pairInB(singleProof.getTheta(), crs.pairing, true));
        } else {//used for aysmmetric
            if (statement.getB().getLength() != 0) {
                NewVector tmp = crs.iota_MME(statement.getB());
                lhs = singleProof.getC().pairInB(tmp, crs.pairing, false);//结果是一个PairingTupleElement元素
            } else {
                Element[][] tmpe = Matrix.zeroE(pairing.getGT(), 3, 3);
                lhs = new PairingTupleElement(pairing.getGT(), tmpe);
            }
            TupleElement tmpX = crs.getU_().mulZn(statement.getT());
            TupleElement tmp1 = crs.getU_().mulZn(pairing.getZr().newOneElement().getImmutable());
            rhs = tmp1.pair(tmpX, pairing);
            rhs = rhs
                    .add(crs.getV().pairInB(singleProof.getTheta(), crs.pairing, false));//for test
        }
        return lhs.isEqual(rhs);
    }
}
