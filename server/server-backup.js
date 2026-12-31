import express from 'express';
import cors from 'cors';
import mysql from 'mysql2/promise';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import crypto from 'crypto';

import biometricRoutes from './biometric.js';
import onboardingRoutes from './onboarding.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const app = express();
const PORT = process.env.PORT || 5000;

const API_BUILD_ID = 'dentassure-360-recruitment-complete-v4';

// =====================================================
// MIDDLEWARE
// =====================================================

app.use((req, res, next) => {
    res.setHeader('X-DentAssure-API-Build', API_BUILD_ID);
    next();
});

app.use(cors({
    origin: process.env.CLIENT_ORIGIN?.split(',') || true,
    credentials: true
}));

app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// =====================================================
// MYSQL CONNECTION
// =====================================================

const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'dentassure',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
    charset: 'utf8mb4'
});

// =====================================================
// FILE UPLOAD CONFIGURATION
// =====================================================

const uploadDir = path.join(__dirname, 'uploads', 'chat');

fs.mkdirSync(uploadDir, { recursive: true });

app.use('/uploads', express.static(
    path.join(__dirname, 'uploads')
));

const upload = multer({
    dest: uploadDir,
    limits: {
        fileSize: 20 * 1024 * 1024
    }
});

// =====================================================
// CANDIDATE TOKEN AUTHENTICATION
// =====================================================

const TOKEN_SECRET =
    process.env.CANDIDATE_PORTAL_SECRET ||
    crypto.randomBytes(32).toString('hex');

if (
    process.env.NODE_ENV === 'production' &&
    !process.env.CANDIDATE_PORTAL_SECRET
) {
    throw new Error(
        'CANDIDATE_PORTAL_SECRET must be configured in production.'
    );
}

// Generate token
function createToken(candidateId, username) {
    const payload = Buffer.from(JSON.stringify({
        candidate_id: Number(candidateId),
        username,
        exp: Math.floor(Date.now() / 1000) + (8 * 60 * 60)
    })).toString('base64url');

    const signature = crypto
        .createHmac('sha256', TOKEN_SECRET)
        .update(payload)
        .digest('base64url');

    return `${payload}.${signature}`;
}

// Verify token
function verifyToken(token) {
    try {
        const [payload, signature] = String(token || '').split('.');

        if (!payload || !signature) {
            return null;
        }

        const expected = crypto
            .createHmac('sha256', TOKEN_SECRET)
            .update(payload)
            .digest();

        const supplied = Buffer.from(signature, 'base64url');

        if (
            supplied.length !== expected.length ||
            !crypto.timingSafeEqual(supplied, expected)
        ) {
            return null;
        }

        const decoded = JSON.parse(
            Buffer.from(payload, 'base64url').toString('utf8')
        );

        if (!decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) {
            return null;
        }

        return decoded;
    } catch {
        return null;
    }
}
        if (!payload || !signature) {
            return null;
        }

        const expected = crypto
            .createHmac('sha256', TOKEN_SECRET)
            .update(payload)
            .digest();

        const supplied = Buffer.from(signature, 'base64url');

        if (
            expected.length !== supplied.length ||
            !crypto.timingSafeEqual(expected, supplied)
        ) {
            return null;
        }

        const data = JSON.parse(
            Buffer.from(payload, 'base64url').toString('utf8')
        );

        if (
            !data.candidate_id ||
            !data.username ||
            !data.exp ||
            data.exp < Math.floor(Date.now() / 1000)
        ) {
            return null;
        }

        return data;

    } catch {
        return null;
    }
}

// =====================================================
// AUTHENTICATE CANDIDATE
// =====================================================

function authenticateCandidate(req, res, next) {
    const authorization = req.headers.authorization || '';

    if (!authorization.startsWith('Bearer ')) {
        return res.status(401).json({
            success: false,
            message: 'Candidate login is required.'
        });
    }

    const session = verifyToken(authorization.slice(7));

    if (!session) {
        return res.status(401).json({
            success: false,
            message: 'Your session is invalid or expired.'
        });
    }

    req.candidate = {
        id: Number(session.candidate_id),
        username: session.username
    };

    next();
}

// =====================================================
// PASSWORD HELPERS
// =====================================================

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');

    const hash = crypto
        .scryptSync(password, salt, 64)
        .toString('hex');

    return `${salt}:${hash}`;
}

function verifyPassword(password, storedValue) {
    try {
        const [salt, storedHash] =
            String(storedValue || '').split(':');

        if (!salt || !storedHash) {
            return false;
        }

        const actual = crypto.scryptSync(
            password,
            salt,
            64
        );

        const expected = Buffer.from(storedHash, 'hex');

        return (
            actual.length === expected.length &&
            crypto.timingSafeEqual(actual, expected)
        );

    } catch {
        return false;
    }
}

// =====================================================
// COMMON HELPERS
// =====================================================

function sendServerError(res, error) {
    console.error('[DentAssure API Error]', error);

    return res.status(500).json({
        success: false,
        message: 'A server error occurred. Check the backend terminal.'
    });
}

function makeTemporaryPassword() {
    return `DA-${crypto.randomBytes(12).toString('base64url')}-9!`;
}

function makeUsername() {
    return `da_${crypto.randomBytes(8).toString('hex')}`;
}

function splitName(value) {
    const parts = String(value || '')
        .trim()
        .split(/\s+/);

    return {
        firstName: parts.shift() || '',
        lastName: parts.join(' ')
    };
}
// =====================================================
// AUTHENTICATE CANDIDATE
// =====================================================

function authenticateCandidate(req, res, next) {
    const authorization = req.headers.authorization || '';

    if (!authorization.startsWith('Bearer ')) {
        return res.status(401).json({
            success: false,
            message: 'Candidate login is required.'
        });
    }

    const session = verifyToken(authorization.slice(7));

    if (!session) {
        return res.status(401).json({
            success: false,
            message: 'Your session is invalid or expired.'
        });
    }

    req.candidate = {
        id: Number(session.candidate_id),
        username: session.username
    };

    next();
}


// =====================================================
// PASSWORD HELPERS
// =====================================================

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');

    const hash = crypto
        .scryptSync(password, salt, 64)
        .toString('hex');

    return `${salt}:${hash}`;
}

function verifyPassword(password, storedValue) {
    try {
        const [salt, storedHash] =
            String(storedValue || '').split(':');

        if (!salt || !storedHash) {
            return false;
        }

        const actual = crypto.scryptSync(
            password,
            salt,
            64
        );

        const expected = Buffer.from(storedHash, 'hex');

        return (
            actual.length === expected.length &&
            crypto.timingSafeEqual(actual, expected)
        );

    } catch {
        return false;
    }
}


// =====================================================
// COMMON HELPERS
// =====================================================

function sendServerError(res, error) {
    console.error('[DentAssure API Error]', error);

    return res.status(500).json({
        success: false,
        message: 'A server error occurred. Check the backend terminal.'
    });
}

function makeTemporaryPassword() {
    return `DA-${crypto.randomBytes(12).toString('base64url')}-9!`;
}

function makeUsername() {
    return `da_${crypto.randomBytes(8).toString('hex')}`;
}

function splitName(value) {
    const parts = String(value || '')
        .trim()
        .split(/\s+/)
        .filter(Boolean);

    return {
        firstName: parts.shift() || '',
        lastName: parts.join(' ') || null
    };
}
// =====================================================
// GET CHAT MESSAGES
// =====================================================

app.get('/api/messages/:employeeId', async (req, res) => {
    try {
        const employeeId = Number(req.params.employeeId);

        if (!Number.isInteger(employeeId) || employeeId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid employee ID.'
            });
        }

        const [messages] = await pool.query(`
            SELECT
                cm.id,
                cm.sender_id,
                cm.receiver_id,
                cm.message,
                cm.file_name,
                cm.file_path,
                cm.is_read,
                DATE_FORMAT(
                    cm.created_at,
                    '%Y-%m-%d %H:%i:%s'
                ) AS created_at,
                CASE
                    WHEN cm.sender_id IS NULL
                    THEN 'Management'
                    ELSE COALESCE(e.name, 'Staff')
                END AS sender_name
            FROM chat_messages cm
            LEFT JOIN employees e
                ON e.id = cm.sender_id
            WHERE
                (
                    cm.sender_id IS NULL
                    AND cm.receiver_id = ?
                )
                OR
                (
                    cm.sender_id = ?
                    AND cm.receiver_id IS NULL
                )
            ORDER BY cm.id ASC
        `, [employeeId, employeeId]);

        await pool.query(`
            UPDATE chat_messages
            SET is_read = 1
            WHERE sender_id IS NULL
              AND receiver_id = ?
        `, [employeeId]);

        res.json({
            success: true,
            messages
        });

    } catch (error) {
        sendServerError(res, error);
    }
});


// =====================================================
// SEND CHAT MESSAGE
// =====================================================

app.post('/api/messages', async (req, res) => {
    try {
        const {
            senderType,
            employeeId,
            message
        } = req.body || {};

        if (
            typeof message !== 'string' ||
            !message.trim()
        ) {
            return res.status(400).json({
                success: false,
                message: 'Message cannot be empty.'
            });
        }

        if (!['management', 'employee'].includes(senderType)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid sender type.'
            });
        }

        const id = Number(employeeId);

        if (!Number.isInteger(id) || id <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Valid employee ID is required.'
            });
        }

        const sender =
            senderType === 'management' ? null : id;

        const receiver =
            senderType === 'management' ? id : null;

        const [result] = await pool.query(`
            INSERT INTO chat_messages
                (sender_id, receiver_id, message, is_read)
            VALUES (?, ?, ?, 0)
        `, [
            sender,
            receiver,
            message.trim()
        ]);

        res.status(201).json({
            success: true,
            message: 'Message sent successfully.',
            message_id: result.insertId
        });

    } catch (error) {
        sendServerError(res, error);
    }
});
// =====================================================
// UPLOAD CHAT FILE
// =====================================================

app.post(
    '/api/upload',
    upload.single('file'),
    async (req, res) => {
        let temporaryPath = req.file?.path;

        try {
            if (!req.file) {
                return res.status(400).json({
                    success: false,
                    message: 'Please select a file.'
                });
            }

            const ext = path
                .extname(req.file.originalname)
                .toLowerCase();

            const allowedExtensions = [
                '.pdf', '.doc', '.docx',
                '.xls', '.xlsx', '.ppt', '.pptx',
                '.txt', '.jpg', '.jpeg', '.png', '.zip'
            ];

            if (!allowedExtensions.includes(ext)) {
                fs.unlinkSync(req.file.path);
                temporaryPath = null;

                return res.status(400).json({
                    success: false,
                    message: 'File type is not allowed.'
                });
            }

            const senderType = req.body.senderType;
            const employeeId = Number(req.body.employeeId);

            if (
                !['management', 'employee'].includes(senderType) ||
                !Number.isInteger(employeeId) ||
                employeeId <= 0
            ) {
                fs.unlinkSync(req.file.path);
                temporaryPath = null;

                return res.status(400).json({
                    success: false,
                    message: 'Valid sender type and employee ID are required.'
                });
            }

            const safeName =
                `chat_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;

            const destination = path.join(uploadDir, safeName);

            fs.renameSync(req.file.path, destination);
            temporaryPath = null;

            const sender =
                senderType === 'management' ? null : employeeId;

            const receiver =
                senderType === 'management' ? employeeId : null;

            const relativePath = `uploads/chat/${safeName}`;

            const [result] = await pool.query(`
                INSERT INTO chat_messages
                (
                    sender_id,
                    receiver_id,
                    message,
                    file_name,
                    file_path,
                    is_read
                )
                VALUES (?, ?, ?, ?, ?, 0)
            `, [
                sender,
                receiver,
                `File: ${req.file.originalname}`,
                req.file.originalname,
                relativePath
            ]);

            return res.status(201).json({
                success: true,
                file_name: req.file.originalname,
                file_path: relativePath,
                message_id: result.insertId
            });

        } catch (error) {
            if (
                temporaryPath &&
                fs.existsSync(temporaryPath)
            ) {
                fs.unlinkSync(temporaryPath);
            }

            return sendServerError(res, error);
        }
    }
);


// =====================================================
// RECRUITMENT ROLES APIs
// =====================================================


// GET ALL RECRUITMENT ROLES
// GET /api/recruitment/roles

app.get('/api/recruitment/roles', async (req, res) => {
    try {
        const [roles] = await pool.query(`
            SELECT
                id,
                title,
                department,
                openings,
                employment_type,
                location,
                priority,
                reason,
                skills,
                qualification,
                deadline,
                job_description,
                job_description AS description,
                status,
                created_at
            FROM recruitment_roles
            ORDER BY created_at DESC, id DESC
        `);

        return res.json({
            success: true,
            roles,
            total: roles.length
        });

    } catch (error) {
        console.error('GET RECRUITMENT ROLES ERROR:', error);
        return sendServerError(res, error);
    }
});


// CREATE RECRUITMENT ROLE
// POST /api/recruitment/roles

app.post('/api/recruitment/roles', async (req, res) => {
    try {
        const {
            title,
            department,
            openings = 1,
            employment_type = 'Full-time',
            location = null,
            priority = 'Normal',
            reason = null,
            skills = null,
            qualification = null,
            deadline = null,
            job_description = null,
            status = 'Open'
        } = req.body || {};

        if (!title || !String(title).trim()) {
            return res.status(400).json({
                success: false,
                message: 'Job title is required.'
            });
        }

        const [result] = await pool.query(`
            INSERT INTO recruitment_roles
            (
                title,
                department,
                openings,
                employment_type,
                location,
                priority,
                reason,
                skills,
                qualification,
                deadline,
                job_description,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `, [
            String(title).trim(),
            department || null,
            Number(openings) || 1,
            employment_type,
            location,
            priority,
            reason,
            skills,
            qualification,
            deadline || null,
            job_description,
            status
        ]);

        return res.status(201).json({
            success: true,
            message: 'Recruitment role created successfully.',
            role_id: result.insertId
        });

    } catch (error) {
        console.error('CREATE RECRUITMENT ROLE ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// APPROVE / UPDATE RECRUITMENT ROLE STATUS
// PATCH /api/recruitment/roles/:id/status
// =====================================================

app.patch('/api/recruitment/roles/:id/status', async (req, res) => {
    try {
        const roleId = Number(req.params.id);

        if (!Number.isInteger(roleId) || roleId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid recruitment role ID.'
            });
        }

        const rawStatus =
            req.body?.status ??
            req.body?.newStatus ??
            req.body?.new_status ??
            req.body?.action ??
            '';

        let status = String(rawStatus)
            .trim()
            .toLowerCase()
            .replace(/[ -]+/g, '_');

        const statusMap = {
            approve: 'published',
            approved: 'published',
            publish: 'published',
            approve_and_publish: 'published',
            'approve_&_publish': 'published',
            reopen: 'open',
            close: 'closed',
            hold: 'on_hold',
            reject: 'rejected'
        };

        status = statusMap[status] || status;

        const allowedStatuses = [
            'pending_approval',
            'published',
            'open',
            'closed',
            'on_hold',
            'rejected'
        ];

        if (!allowedStatuses.includes(status)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid recruitment role status.',
                allowedStatuses
            });
        }

        const [result] = await pool.query(`
            UPDATE recruitment_roles
            SET status = ?
            WHERE id = ?
        `, [status, roleId]);

        if (result.affectedRows === 0) {
            return res.status(404).json({
                success: false,
                message: 'Recruitment role not found.'
            });
        }

        const [rows] = await pool.query(`
            SELECT *
            FROM recruitment_roles
            WHERE id = ?
            LIMIT 1
        `, [roleId]);

        return res.json({
            success: true,
            message: 'Recruitment role status updated successfully.',
            role: rows[0]
        });

    } catch (error) {
        console.error('UPDATE RECRUITMENT ROLE STATUS ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// CANDIDATE APPLICATION REGISTRATION
// POST /api/recruitment/applications
// =====================================================


// =====================================================
// CANDIDATE APPLICATION REGISTRATION
// POST /api/recruitment/applications
// =====================================================

app.post('/api/recruitment/applications', async (req, res) => {
    let connection;

    try {
        const {
            name,
            first_name,
            last_name,
            email,
            phone,
            qualification,
            experience,
            experience_years,
            resume_name,
            resume_path,
            job_id
        } = req.body || {};

        // ---------------------------------------------
        // 1. NORMALIZE CANDIDATE DETAILS
        // ---------------------------------------------

        const candidateFullName = String(
            name || `${first_name || ''} ${last_name || ''}`
        ).trim();

        const candidateEmail = String(email || '')
            .trim()
            .toLowerCase();

        const candidatePhone = String(phone || '').trim();

        const candidateQualification = String(
            qualification || ''
        ).trim();

        const candidateResume = String(
            resume_path || resume_name || ''
        ).trim();

        // ---------------------------------------------
        // 2. VALIDATE REQUIRED FIELDS
        // ---------------------------------------------

        if (
            !candidateFullName ||
            !candidateEmail ||
            !candidatePhone
        ) {
            return res.status(400).json({
                success: false,
                message: 'Name, email and phone number are required.'
            });
        }

        if (
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidateEmail)
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid email address.'
            });
        }

        if (!/^[+0-9()\-\s]{10,18}$/.test(candidatePhone)) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid mobile number.'
            });
        }

        // ---------------------------------------------
        // 3. SPLIT CANDIDATE NAME
        // ---------------------------------------------

        const nameParts = splitName(candidateFullName);

        const firstName = first_name
            ? String(first_name).trim()
            : nameParts.firstName;

        const lastName = last_name
            ? String(last_name).trim()
            : nameParts.lastName;

        if (!firstName) {
            return res.status(400).json({
                success: false,
                message: 'Candidate first name is required.'
            });
        }

        // ---------------------------------------------
        // 4. VALIDATE EXPERIENCE
        // ---------------------------------------------

        const experienceValue = Number(
            experience_years ?? experience ?? 0
        );

        if (
            !Number.isFinite(experienceValue) ||
            experienceValue < 0 ||
            experienceValue > 99.9
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please enter valid experience in years.'
            });
        }

        // ---------------------------------------------
        // 5. VERIFY SELECTED RECRUITMENT ROLE
        // ---------------------------------------------

        let selectedJobId = null;

        if (
            job_id !== undefined &&
            job_id !== null &&
            job_id !== ''
        ) {
            selectedJobId = Number(job_id);

            if (
                !Number.isInteger(selectedJobId) ||
                selectedJobId <= 0
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'Invalid job selection.'
                });
            }

            const [jobs] = await pool.query(`
                SELECT id, title, department
                FROM recruitment_roles
                WHERE id = ?
                  AND status IN ('published', 'open')
                  AND (
                      deadline IS NULL
                      OR deadline >= CURDATE()
                  )
                LIMIT 1
            `, [selectedJobId]);

            if (!jobs.length) {
                return res.status(400).json({
                    success: false,
                    message: 'This job is no longer accepting applications.'
                });
            }
        }

        // ---------------------------------------------
        // 6. GENERATE APPLICATION NUMBER
        // ---------------------------------------------

        const applicationReference =
            'DA-' +
            Date.now() +
            '-' +
            crypto.randomBytes(3).toString('hex').toUpperCase();

        // Use application reference as portal username
        const username = applicationReference;

        // Generate secure temporary password
        const temporaryPassword = makeTemporaryPassword();

        // Store only password hash
        const passwordHash = hashPassword(temporaryPassword);

        // ---------------------------------------------
        // 7. START DATABASE TRANSACTION
        // ---------------------------------------------

        connection = await pool.getConnection();

        await connection.beginTransaction();

        // ---------------------------------------------
        // 8. INSERT CANDIDATE APPLICATION
        // ---------------------------------------------

        const [candidateResult] = await connection.query(`
            INSERT INTO recruitment_candidates
            (
                candidate_code,
                job_id,
                first_name,
                last_name,
                email,
                phone,
                qualification,
                experience_years,
                resume_path,
                application_status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'applied')
        `, [
            applicationReference,
            selectedJobId,
            firstName,
            lastName || null,
            candidateEmail,
            candidatePhone,
            candidateQualification || null,
            experienceValue,
            candidateResume || null
        ]);

        const candidateId = candidateResult.insertId;

        if (!candidateId) {
            throw new Error(
                'Candidate database ID was not generated.'
            );
        }

        // ---------------------------------------------
        // 9. CREATE CANDIDATE PORTAL ACCOUNT
        // ---------------------------------------------

        await connection.query(`
            INSERT INTO recruitment_candidate_accounts
            (
                candidate_id,
                username,
                password_hash,
                must_change_password,
                account_status
            )
            VALUES (?, ?, ?, 1, 'active')
        `, [
            candidateId,
            username,
            passwordHash
        ]);

        // ---------------------------------------------
        // 10. COMMIT TRANSACTION
        // ---------------------------------------------

        await connection.commit();

        // ---------------------------------------------
        // 11. RETURN APPLICATION CONFIRMATION
        // ---------------------------------------------

        res.setHeader('Cache-Control', 'no-store');

        console.log(
            '[DentAssure] Candidate application received:',
            applicationReference
        );

        return res.status(201).json({
            success: true,

            message: 'Your application has been submitted successfully.',

            application_id: candidateId,

            application_reference: applicationReference,

            candidate_name: candidateFullName,

            username: username,

            temporary_password: temporaryPassword,

            must_change_password: true,

            application_status: 'applied',

            stage: 'Applied'
        });

    } catch (error) {

        // ---------------------------------------------
        // 12. ROLLBACK IF SOMETHING FAILS
        // ---------------------------------------------

        if (connection) {
            await connection.rollback().catch(() => {});
        }

        console.error(
            '[DentAssure] Candidate registration error:',
            error
        );

        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({
                success: false,
                message: 'This application reference or account already exists.'
            });
        }

        return sendServerError(res, error);

    } finally {

        // ---------------------------------------------
        // 13. RELEASE DATABASE CONNECTION
        // ---------------------------------------------

        if (connection) {
            connection.release();
        }
    }
});

        // Generate application reference and candidate credentials
        const applicationReference =
            'DA-' +
            Date.now() +
            '-' +
            crypto.randomBytes(3).toString('hex').toUpperCase();

        const username = applicationReference;

        // Temporary password: candidate's mobile number
        const temporaryPassword = candidatePhone;
        const passwordHash = hashPassword(temporaryPassword);

        connection = await pool.getConnection();
        await connection.beginTransaction();

        // Insert candidate application
        const [candidateResult] = await connection.query(`
            INSERT INTO recruitment_candidates
            (
                candidate_code,
                job_id,
                first_name,
                last_name,
                email,
                phone,
                location,
                qualification,
                experience_years,
                notice_period,
                skills,
                linkedin,
                cover_letter,
                resume_path,
                resume_name,
                job_title,
                department,
                application_status,
                consent_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                'applied',
                CURRENT_TIMESTAMP
            )
        `, [
            applicationReference,
            selectedJobId,
            firstName,
            lastName,
            candidateEmail,
            candidatePhone,
            candidateLocation,
            candidateQualification,
            experienceValue,
            notice_period || null,
            candidateSkills,
            linkedin || null,
            candidateCoverLetter,
            resume_path || resume_name || null,
            resume_name || null,
            verifiedJobTitle,
            verifiedDepartment || null
        ]);

        const candidateId = candidateResult.insertId;

        if (!candidateId) {
            throw new Error('Candidate database ID was not generated.');
        }

        // Create candidate portal account
        await connection.query(`
            INSERT INTO recruitment_candidate_accounts
            (
                candidate_id,
                username,
                password_hash,
                must_change_password,
                account_status
            )
            VALUES (?, ?, ?, 1, 'active')
        `, [
            candidateId,
            username,
            passwordHash
        ]);

        await connection.commit();

        res.setHeader('Cache-Control', 'no-store');

        return res.status(201).json({
            success: true,
            message: 'Thank you for your interest. Your application has been received.',
            application_id: candidateId,
            application_reference: applicationReference,
            username,
            temporary_password: temporaryPassword,
            must_change_password: true,
            application_status: 'applied',
            stage: 'Applied'
        });

    } catch (error) {
        if (connection) {
            await connection.rollback().catch(() => {});
        }

        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({
                success: false,
                message: 'An application with these details already exists. Please contact recruitment if you need help.'
            });
        }

        console.error('CANDIDATE APPLICATION ERROR:', error);

        return res.status(500).json({
            success: false,
            message: 'Unable to submit your application. Please try again.'
        });

    } finally {
        if (connection) {
            connection.release();
        }
    }
});
// =====================================================
// CANDIDATE LOGIN
// POST /api/recruitment/candidate/login
// =====================================================

app.post('/api/recruitment/candidate/login', async (req, res) => {
    try {
        const { username, password } = req.body || {};

        if (
            typeof username !== 'string' ||
            typeof password !== 'string' ||
            !username.trim() ||
            !password
        ) {
            return res.status(400).json({
                success: false,
                message: 'Username and password are required.'
            });
        }

        const [accounts] = await pool.query(`
            SELECT
                id,
                candidate_id,
                username,
                password_hash,
                must_change_password,
                account_status
            FROM recruitment_candidate_accounts
            WHERE username = ?
            LIMIT 1
        `, [username.trim()]);

        if (!accounts.length) {
            return res.status(401).json({
                success: false,
                message: 'Invalid username or password.'
            });
        }

        const account = accounts[0];

        if (account.account_status !== 'active') {
            return res.status(403).json({
                success: false,
                message: 'Your candidate account is not active.'
            });
        }

        const validPassword = verifyPassword(
            password,
            account.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                success: false,
                message: 'Invalid username or password.'
            });
        }

        const token = createToken(
            account.candidate_id,
            account.username
        );

        await pool.query(`
            UPDATE recruitment_candidate_accounts
            SET
                first_login_at = COALESCE(first_login_at, NOW()),
                last_login_at = NOW()
            WHERE id = ?
        `, [account.id]);

        res.setHeader('Cache-Control', 'no-store');

        return res.json({
            success: true,
            message: 'Candidate login successful.',
            token,
            username: account.username,
            application_id: account.candidate_id,
            must_change_password: Boolean(
                account.must_change_password
            )
        });

    } catch (error) {
        console.error('[DentAssure] Candidate login error:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// CANDIDATE APPLICATION TRACKING
// GET /api/recruitment/candidate/application
// =====================================================

app.get(
    '/api/recruitment/candidate/application',
    authenticateCandidate,
    async (req, res) => {
        try {
            const [rows] = await pool.query(`
                SELECT
                    c.id AS application_id,
                    c.candidate_code,
                    c.first_name,
                    c.last_name,
                    c.email,
                    c.phone,
                    c.qualification,
                    c.experience_years,
                    c.resume_path,
                    c.application_status,
                    c.created_at,
                    c.job_id,
                    r.title AS job_title,
                    r.department,
                    a.username,
                    a.must_change_password,
                    a.first_login_at,
                    a.last_login_at
                FROM recruitment_candidates c
                INNER JOIN recruitment_candidate_accounts a
                    ON a.candidate_id = c.id
                LEFT JOIN recruitment_roles r
                    ON r.id = c.job_id
                WHERE c.id = ?
                  AND a.username = ?
                  AND a.account_status = 'active'
                LIMIT 1
            `, [
                req.candidate.id,
                req.candidate.username
            ]);

            if (!rows.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Candidate application not found.'
                });
            }

            const application = rows[0];

            application.name = [
                application.first_name,
                application.last_name
            ].filter(Boolean).join(' ');

            application.stage = statusToStage(
                application.application_status
            );

            application.applied_at = application.created_at;

            const stages = [
                'Applied',
                'Screening',
                'Shortlisted',
                'Interview Scheduled',
                'Interview Completed',
                'Selected',
                'Consent',
                'Documents',
                'Onboarding',
                'Employee'
            ];

            const stageIndex = stages.indexOf(application.stage);

            application.milestones = stages.map((stage, index) => ({
                key: stage,
                label: stage,
                completed: stageIndex >= 0 && index <= stageIndex
            }));

            res.setHeader('Cache-Control', 'no-store');

            return res.json({
                success: true,
                application,
                stage: application.stage
            });

        } catch (error) {
            console.error('CANDIDATE TRACKING ERROR:', error);
            return sendServerError(res, error);
        }
    }
);
// =====================================================
// CHANGE CANDIDATE PASSWORD
// POST /api/recruitment/candidate/change-password
// =====================================================

app.post(
    '/api/recruitment/candidate/change-password',
    authenticateCandidate,
    async (req, res) => {
        try {
            const {
                current_password,
                new_password,
                confirm_password
            } = req.body || {};

            if (
                !current_password ||
                !new_password ||
                !confirm_password
            ) {
                return res.status(400).json({
                    success: false,
                    message: 'All password fields are required.'
                });
            }

            if (new_password.length < 8) {
                return res.status(400).json({
                    success: false,
                    message: 'New password must contain at least 8 characters.'
                });
            }

            if (new_password !== confirm_password) {
                return res.status(400).json({
                    success: false,
                    message: 'New password and confirmation do not match.'
                });
            }

            if (current_password === new_password) {
                return res.status(400).json({
                    success: false,
                    message: 'Your new password must be different from your current password.'
                });
            }

            const [accounts] = await pool.query(`
                SELECT
                    id,
                    password_hash,
                    account_status
                FROM recruitment_candidate_accounts
                WHERE candidate_id = ?
                  AND username = ?
                LIMIT 1
            `, [
                req.candidate.id,
                req.candidate.username
            ]);

            if (!accounts.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Candidate account not found.'
                });
            }

            const account = accounts[0];

            if (account.account_status !== 'active') {
                return res.status(403).json({
                    success: false,
                    message: 'Your candidate account is not active.'
                });
            }

            if (!verifyPassword(
                current_password,
                account.password_hash
            )) {
                return res.status(401).json({
                    success: false,
                    message: 'Current password is incorrect.'
                });
            }

            const newPasswordHash = hashPassword(new_password);

            await pool.query(`
                UPDATE recruitment_candidate_accounts
                SET
                    password_hash = ?,
                    must_change_password = 0,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            `, [
                newPasswordHash,
                account.id
            ]);

            res.setHeader('Cache-Control', 'no-store');

            return res.json({
                success: true,
                message: 'Password changed successfully.',
                must_change_password: false
            });

        } catch (error) {
            console.error('CANDIDATE PASSWORD CHANGE ERROR:', error);
            return sendServerError(res, error);
        }
    }
);
// =====================================================
// GET ALL CANDIDATE APPLICATIONS
// GET /api/recruitment/applications
// =====================================================

app.get('/api/recruitment/applications', async (req, res) => {
    try {
        const {
            status,
            search,
            job_id
        } = req.query;

        let sql = `
            SELECT
                c.id AS application_id,
                c.candidate_code,
                c.first_name,
                c.last_name,
                CONCAT_WS(' ', c.first_name, c.last_name) AS name,
                c.email,
                c.phone,
                c.location,
                c.qualification,
                c.experience_years,
                c.notice_period,
                c.skills,
                c.linkedin,
                c.cover_letter,
                c.resume_name,
                c.resume_path,
                c.job_id,
                c.job_title,
                c.department,
                c.application_status,
                c.created_at,
                c.updated_at,
                a.username,
                a.account_status
            FROM recruitment_candidates c
            LEFT JOIN recruitment_candidate_accounts a
                ON a.candidate_id = c.id
            WHERE 1 = 1
        `;

        const params = [];

        if (status) {
            sql += ` AND c.application_status = ?`;
            params.push(String(status).trim().toLowerCase());
        }

        if (search) {
            sql += `
                AND (
                    c.candidate_code LIKE ?
                    OR c.first_name LIKE ?
                    OR c.last_name LIKE ?
                    OR c.email LIKE ?
                    OR c.phone LIKE ?
                    OR c.job_title LIKE ?
                )
            `;

            const searchValue = `%${String(search).trim()}%`;

            params.push(
                searchValue,
                searchValue,
                searchValue,
                searchValue,
                searchValue,
                searchValue
            );
        }

        if (job_id) {
            sql += ` AND c.job_id = ?`;
            params.push(Number(job_id));
        }

        sql += ` ORDER BY c.created_at DESC`;

        const [applications] = await pool.query(sql, params);

        return res.json({
            success: true,
            total: applications.length,
            applications
        });

    } catch (error) {
        console.error('GET CANDIDATE APPLICATIONS ERROR:', error);
        return sendServerError(res, error);
    }
});


// =====================================================
// GET APPLICATION DETAILS BY ID
// GET /api/recruitment/applications/:id
// =====================================================

app.get('/api/recruitment/applications/:id', async (req, res) => {
    try {
        const applicationId = Number(req.params.id);

        if (!Number.isInteger(applicationId) || applicationId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid application ID.'
            });
        }

        const [applications] = await pool.query(`
            SELECT
                c.*,
                CONCAT_WS(' ', c.first_name, c.last_name) AS name,
                a.username,
                a.account_status,
                a.must_change_password,
                a.created_at AS account_created_at
            FROM recruitment_candidates c
            LEFT JOIN recruitment_candidate_accounts a
                ON a.candidate_id = c.id
            WHERE c.id = ?
            LIMIT 1
        `, [applicationId]);

        if (!applications.length) {
            return res.status(404).json({
                success: false,
                message: 'Application not found.'
            });
        }

        return res.json({
            success: true,
            application: applications[0]
        });

    } catch (error) {
        console.error('GET APPLICATION DETAILS ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// MANAGEMENT - UPDATE APPLICATION STAGE
// PATCH /api/recruitment/applications/:id/stage
// =====================================================

app.patch('/api/recruitment/applications/:id/stage', async (req, res) => {
    try {
        const applicationId = Number(req.params.id);
        const { stage } = req.body || {};

        if (!Number.isInteger(applicationId) || applicationId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid application ID.'
            });
        }

        if (
            !stage ||
            !Object.prototype.hasOwnProperty.call(stageToStatus, stage)
        ) {
            return res.status(400).json({
                success: false,
                message: 'Invalid application stage.'
            });
        }

        if ([
            'Selected',
            'Consent',
            'Documents',
            'Onboarding',
            'Employee'
        ].includes(stage)) {
            return res.status(400).json({
                success: false,
                message: 'Use the candidate selection process for this stage.'
            });
        }

        const status = stageToStatus[stage];

        const [result] = await pool.query(`
            UPDATE recruitment_candidates
            SET application_status = ?
            WHERE id = ?
        `, [status, applicationId]);

        if (result.affectedRows === 0) {
            const [existing] = await pool.query(`
                SELECT id
                FROM recruitment_candidates
                WHERE id = ?
                LIMIT 1
            `, [applicationId]);

            if (!existing.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Application not found.'
                });
            }
        }

        return res.json({
            success: true,
            message: 'Application stage updated successfully.',
            application_id: applicationId,
            stage,
            application_status: status
        });

    } catch (error) {
        console.error('APPLICATION STAGE ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// MANAGEMENT - SCHEDULE CANDIDATE INTERVIEW
// POST /api/recruitment/interviews
// =====================================================

app.post('/api/recruitment/interviews', async (req, res) => {
    try {
        const {
            application_id,
            interview_date,
            interview_time,
            interview_mode,
            interview_type,
            interviewer,
            meeting_link,
            location,
            notes
        } = req.body || {};

        const candidateId = Number(application_id);

        if (
            !Number.isInteger(candidateId) ||
            candidateId <= 0 ||
            !interview_date ||
            !interview_time ||
            !interview_mode
        ) {
            return res.status(400).json({
                success: false,
                message: 'Application ID, interview date, time and mode are required.'
            });
        }

        const allowedModes = [
            'Online',
            'In-person',
            'Phone'
        ];

        if (!allowedModes.includes(interview_mode)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid interview mode.'
            });
        }

        const [candidates] = await pool.query(`
            SELECT id
            FROM recruitment_candidates
            WHERE id = ?
            LIMIT 1
        `, [candidateId]);

        if (!candidates.length) {
            return res.status(404).json({
                success: false,
                message: 'Candidate application not found.'
            });
        }

        const [result] = await pool.query(`
            INSERT INTO recruitment_interviews
            (
                application_id,
                interview_date,
                interview_time,
                interview_mode,
                interview_type,
                interviewer,
                meeting_link,
                location,
                notes,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Scheduled')
        `, [
            candidateId,
            interview_date,
            interview_time,
            interview_mode,
            interview_type || 'Technical',
            interviewer || null,
            meeting_link || null,
            location || null,
            notes || null
        ]);

        await pool.query(`
            UPDATE recruitment_candidates
            SET application_status = 'interview'
            WHERE id = ?
        `, [candidateId]);

        return res.status(201).json({
            success: true,
            message: 'Interview scheduled successfully.',
            interview_id: result.insertId,
            application_id: candidateId,
            status: 'Scheduled'
        });

    } catch (error) {
        console.error('SCHEDULE INTERVIEW ERROR:', error);
        return sendServerError(res, error);
    }
});


// =====================================================
// GET INTERVIEWS
// GET /api/recruitment/interviews
// =====================================================

app.get('/api/recruitment/interviews', async (req, res) => {
    try {
        const { application_id, status } = req.query;

        let sql = `
            SELECT
                i.*,
                c.first_name,
                c.last_name,
                CONCAT_WS(' ', c.first_name, c.last_name) AS candidate_name,
                c.email,
                c.phone,
                c.candidate_code
            FROM recruitment_interviews i
            INNER JOIN recruitment_candidates c
                ON c.id = i.application_id
            WHERE 1 = 1
        `;

        const params = [];

        if (application_id) {
            sql += ' AND i.application_id = ?';
            params.push(Number(application_id));
        }

        if (status) {
            sql += ' AND i.status = ?';
            params.push(String(status));
        }

        sql += ' ORDER BY i.interview_date DESC, i.interview_time DESC';

        const [interviews] = await pool.query(sql, params);

        return res.json({
            success: true,
            total: interviews.length,
            interviews
        });

    } catch (error) {
        console.error('GET INTERVIEWS ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// SCHEDULE INTERVIEW
// POST /api/recruitment/interviews
// =====================================================

app.post('/api/recruitment/interviews', async (req, res) => {
    try {
        const {
            candidate_id,
            recruitment_role_id,
            interview_date,
            interview_type,
            interviewer_id
        } = req.body || {};

        const candidateId = Number(candidate_id);

        if (
            !Number.isInteger(candidateId) ||
            candidateId <= 0 ||
            !interview_date ||
            !interview_type
        ) {
            return res.status(400).json({
                success: false,
                message: 'Candidate ID, interview date and interview type are required.'
            });
        }

        const [candidates] = await pool.query(`
            SELECT id
            FROM recruitment_candidates
            WHERE id = ?
            LIMIT 1
        `, [candidateId]);

        if (!candidates.length) {
            return res.status(404).json({
                success: false,
                message: 'Candidate application not found.'
            });
        }

        const roleId = recruitment_role_id
            ? Number(recruitment_role_id)
            : null;

        const interviewerId = interviewer_id
            ? Number(interviewer_id)
            : null;

        const [result] = await pool.query(`
            INSERT INTO recruitment_interviews
            (
                candidate_id,
                recruitment_role_id,
                interview_date,
                interview_type,
                interviewer_id,
                interview_status,
                result
            )
            VALUES (?, ?, ?, ?, ?, 'scheduled', 'pending')
        `, [
            candidateId,
            roleId,
            interview_date,
            interview_type,
            interviewerId
        ]);

        await pool.query(`
            UPDATE recruitment_candidates
            SET application_status = 'interview'
            WHERE id = ?
        `, [candidateId]);

        return res.status(201).json({
            success: true,
            message: 'Interview scheduled successfully.',
            interview_id: result.insertId,
            candidate_id: candidateId,
            interview_status: 'scheduled',
            result: 'pending'
        });

    } catch (error) {
        console.error('SCHEDULE INTERVIEW ERROR:', error);
        return sendServerError(res, error);
    }
});


// =====================================================
// GET INTERVIEWS
// GET /api/recruitment/interviews
// =====================================================

app.get('/api/recruitment/interviews', async (req, res) => {
    try {
        const { candidate_id, interview_status, result } = req.query;

        let sql = `
            SELECT
                i.id,
                i.candidate_id,
                i.recruitment_role_id,
                i.interview_date,
                i.interview_type,
                i.interviewer_id,
                i.interview_status,
                i.feedback,
                i.result,
                i.created_at,
                c.candidate_code,
                c.first_name,
                c.last_name,
                CONCAT_WS(' ', c.first_name, c.last_name) AS candidate_name,
                c.email,
                c.phone,
                c.job_title
            FROM recruitment_interviews i
            INNER JOIN recruitment_candidates c
                ON c.id = i.candidate_id
            WHERE 1 = 1
        `;

        const params = [];

        if (candidate_id) {
            sql += ' AND i.candidate_id = ?';
            params.push(Number(candidate_id));
        }

        if (interview_status) {
            sql += ' AND i.interview_status = ?';
            params.push(String(interview_status));
        }

        if (result) {
            sql += ' AND i.result = ?';
            params.push(String(result));
        }

        sql += ' ORDER BY i.interview_date DESC';

        const [interviews] = await pool.query(sql, params);

        return res.json({
            success: true,
            total: interviews.length,
            interviews
        });

    } catch (error) {
        console.error('GET INTERVIEWS ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// UPDATE INTERVIEW RESULT
// PATCH /api/recruitment/interviews/:id/result
// =====================================================

app.patch('/api/recruitment/interviews/:id/result', async (req, res) => {
    let connection;

    try {
        const interviewId = Number(req.params.id);

        const {
            result,
            feedback
        } = req.body || {};

        const allowedResults = [
            'pending',
            'selected',
            'rejected',
            'next_round'
        ];

        if (!Number.isInteger(interviewId) || interviewId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid interview ID.'
            });
        }

        if (!allowedResults.includes(result)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid interview result.'
            });
        }

        connection = await pool.getConnection();
        await connection.beginTransaction();

        const [interviews] = await connection.query(`
            SELECT id, candidate_id
            FROM recruitment_interviews
            WHERE id = ?
            FOR UPDATE
        `, [interviewId]);

        if (!interviews.length) {
            await connection.rollback();

            return res.status(404).json({
                success: false,
                message: 'Interview not found.'
            });
        }

        const candidateId = interviews[0].candidate_id;

        await connection.query(`
            UPDATE recruitment_interviews
            SET
                result = ?,
                feedback = ?,
                interview_status = 'completed'
            WHERE id = ?
        `, [
            result,
            feedback || null,
            interviewId
        ]);

        // Update the candidate's recruitment status
        let candidateStatus = null;

        if (result === 'selected') {
            candidateStatus = 'selected';
        } else if (result === 'rejected') {
            candidateStatus = 'rejected';
        } else if (result === 'next_round') {
            candidateStatus = 'shortlisted';
        }

        if (candidateStatus) {
            await connection.query(`
                UPDATE recruitment_candidates
                SET application_status = ?
                WHERE id = ?
            `, [
                candidateStatus,
                candidateId
            ]);
        }

        await connection.commit();

        return res.json({
            success: true,
            message: 'Interview result updated successfully.',
            interview_id: interviewId,
            candidate_id: candidateId,
            result,
            application_status: candidateStatus
        });

    } catch (error) {
        if (connection) {
            await connection.rollback().catch(() => {});
        }

        console.error('UPDATE INTERVIEW RESULT ERROR:', error);
        return sendServerError(res, error);

    } finally {
        if (connection) {
            connection.release();
        }
    }
});
// =====================================================
// UPDATE INTERVIEW STATUS
// PATCH /api/recruitment/interviews/:id/status
// =====================================================

app.patch('/api/recruitment/interviews/:id/status', async (req, res) => {
    try {
        const interviewId = Number(req.params.id);
        const { interview_status, interview_date } = req.body || {};

        const allowedStatuses = [
            'scheduled',
            'completed',
            'cancelled',
            'rescheduled'
        ];

        if (!Number.isInteger(interviewId) || interviewId <= 0) {
            return res.status(400).json({
                success: false,
                message: 'Invalid interview ID.'
            });
        }

        if (!allowedStatuses.includes(interview_status)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid interview status.'
            });
        }

        const [result] = await pool.query(`
            UPDATE recruitment_interviews
            SET
                interview_status = ?,
                interview_date = COALESCE(?, interview_date)
            WHERE id = ?
        `, [
            interview_status,
            interview_date || null,
            interviewId
        ]);

        if (!result.affectedRows) {
            const [existing] = await pool.query(
                'SELECT id FROM recruitment_interviews WHERE id = ?',
                [interviewId]
            );

            if (!existing.length) {
                return res.status(404).json({
                    success: false,
                    message: 'Interview not found.'
                });
            }
        }

        return res.json({
            success: true,
            message: 'Interview status updated successfully.',
            interview_id: interviewId,
            interview_status
        });

    } catch (error) {
        console.error('INTERVIEW STATUS ERROR:', error);
        return sendServerError(res, error);
    }
});
// =====================================================
// GLOBAL ERROR HANDLER
// =====================================================

app.use((error, req, res, next) => {
    console.error(
        '[DentAssure] Unhandled server error:',
        error
    );

    if (res.headersSent) {
        return next(error);
    }

    return res.status(error.status || 500).json({
        success: false,
        message: error.message || 'Internal server error.'
    });
});


// =====================================================
// START DENTASSURE 360 API SERVER
// =====================================================

async function startServer() {
    try {
        const connection = await pool.getConnection();

        console.log('MySQL database connected successfully.');

        connection.release();

        app.listen(PORT, () => {
            console.log('========================================');
            console.log('DentAssure 360 API started successfully.');
            console.log(`Server: http://localhost:${PORT}`);
            console.log(`API Version: ${API_BUILD_ID}`);
            console.log('Database: dentassure');
            console.log('========================================');
        });

    } catch (error) {
        console.error(
            'Failed to start DentAssure 360 API:',
            error
        );

        process.exit(1);
    }
}

startServer();