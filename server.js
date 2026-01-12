import express from 'express'
import mongoose from 'mongoose' 
import dotenv from 'dotenv'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import pkg from 'mongoose'
import { verify } from 'crypto'
const {Schema,model}=pkg

dotenv.config();
const app = express();
const port = 3000;
app.use(express.json());
const userSchema = new Schema({
    username:{type:String, required:true, unique:true},
    password:{type:String, required:true},
    role:{type:String,default:"user"}
})

const User = model('User',userSchema);

//connecting db
 mongoose.connect(process.env.MONGODB_URL).then(
 ()=>{
    console.log("Database is connected")
 }
 ).catch((err)=>{
    console.log (`error in db connection${err}`)
 })

app.post('/register',async (req,res)=>{
    const {username,password,role} = req.body
    const hashedpassword = await bcrypt.hash(password,10);
    try{
        const user = await User.create({username,password:hashedpassword,role:role|| "user"})
        res.status(200).json({message:'user created succesfully'})
    }catch(err){
        res.status(500).json({error:err.message})
    }
})

app.post('/login', async(req,res)=>{
    const {username,password} = req.body
    const user = await User.findOne({username})
    if(!user){res.status(400).json({message:"user not found"})} 

     const isMatch = await bcrypt.compare(password,user.password)
     if(!isMatch){res.status(400).json({error:'invalid credentials'})  } 


const token = jwt.sign({userId:user._id,role:user.role},process.env.JWT_SECRET,{expiresIn:"15m"})
res.json({token})

})
const isAdmin=(req,res,next)=>{
    if(req.user.role !=="admin"){
        return res.status(403).json({message:"only admin can access"})
    }
    next();
}


function verifyToken(req,res,next){
    const authHeaders = req.headers['authorization']
    const jwttoken = authHeaders.split(' ')[1];
    if(!jwttoken)return res.status(401).json({error:"invalid token"});
    try{
        const decoded = jwt.verify(jwttoken,process.env.JWT_SECRET)
        req.user= decoded
        next();
    }catch(err){
        res.status(400).json({error:err.message})
    }

}


app.get('/admin/dashboard',verifyToken,isAdmin,(req,res)=>{
res.send("Admin Dashboard")
})


app.get('/profile',verifyToken,async (req,res)=>{

    const olduser = await User.findById(req.user.userId).select('-password')
    res.json(olduser)
})


app.listen(port,()=>{
        console.log("server is running on 3000 port")
})